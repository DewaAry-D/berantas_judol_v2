"""Modul 1: Penambang Klaster Operator & Passive Exposure Scanner (100% Tanpa AI).

Usage:
    python -m src.pipeline.01_cluster_miner --limit 500 --concurrency 15
    python -m src.pipeline.01_cluster_miner --limit 100 --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import fnmatch
import json
import re
import ssl
import sys
import time
from collections import Counter, defaultdict
from typing import Any
from urllib.parse import urljoin

import mmh3
from bs4 import BeautifulSoup

from src.config import get_settings, load_scoring_rules, load_stoplist
from src.db import close_pool, fetch_ready_domains, get_sync_connection, upsert_pipeline_run
from src.models.cluster import ClusterCandidate, DomainFingerprint
from src.utils.deep_validator import validate_deep_finding
from src.utils.http_client import (
    build_async_client,
    detect_block_or_captcha,
    extract_etld_plus_one,
    safe_probe_range,
)
from src.utils.osint_tools import run_dns_lookup

_GA4_RE = re.compile(r"\bG-[A-Z0-9]{6,14}\b")
_UA_RE = re.compile(r"\bUA-\d{4,10}-\d{1,4}\b")
_GTM_RE = re.compile(r"\bGTM-[A-Z0-9]{5,10}\b")
_ADSENSE_RE = re.compile(r"\bca-pub-\d{10,20}\b")
_FBPIXEL_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")
_NMID_RE = re.compile(r"\bID\d{10,20}\b", re.IGNORECASE)
_BANK_ACCT_RE = re.compile(
    r"(?i)\b(bca|bri|bni|mandiri|cimb|bsi|danamon|permata)\b[^0-9]{0,40}(\d[\d\s-]{6,18}\d)"
)
_EWALLET_RE = re.compile(
    r"(?i)\b(dana|ovo|gopay|shopeepay|linkaja)\b[^0-9]{0,40}((?:\+?62|0)8[\d\s-]{7,13}\d)"
)
_SOURCEMAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"<>]+)")

_DEEP_PROBES: list[tuple[str, str]] = [
    ("DEEP_ENV", "/.env"),
    ("DEEP_GIT", "/.git/config"),
    ("DEEP_GIT", "/.git/HEAD"),
    ("DEEP_LOG", "/storage/logs/laravel.log"),
    ("DEEP_SQL", "/backup.sql"),
    ("DEEP_PMA", "/phpmyadmin/"),
    ("DEEP_PMA", "/pma/"),
    ("DEEP_PMA", "/adminer.php"),
    ("DEEP_DIRLIST", "/uploads/"),
    ("DEEP_DIRLIST", "/assets/"),
    ("DEEP_DIRLIST", "/backup/"),
]


def extract_trackers(html: str) -> list[str]:
    """Extract GA4, UA, GTM, AdSense, and Meta Pixel IDs from HTML."""
    found: set[str] = set()
    for regex in (_GA4_RE, _UA_RE, _GTM_RE, _ADSENSE_RE):
        found.update(regex.findall(html or ""))
    for fb_id in _FBPIXEL_RE.findall(html or ""):
        found.add(f"fbq:{fb_id}")
    return sorted(found)


def extract_payment_signals(text: str) -> list[str]:
    """Extract normalized public payment fingerprints (bank, ewallet, QRIS NMID)."""
    signals: set[str] = set()
    if not text:
        return []
    for bank, raw_num in _BANK_ACCT_RE.findall(text):
        digits = re.sub(r"\D+", "", raw_num)
        if 8 <= len(digits) <= 16:
            signals.add(f"BANK:{bank.upper()}:{digits}")
    for wallet, raw_num in _EWALLET_RE.findall(text):
        digits = re.sub(r"\D+", "", raw_num)
        if 9 <= len(digits) <= 14:
            signals.add(f"EWALLET:{wallet.upper()}:{digits}")
    for nmid in _NMID_RE.findall(text):
        signals.add(f"QRIS:{nmid.upper()}")
    return sorted(signals)


def extract_mirror_links(html: str, current_domain: str) -> list[str]:
    """Extract candidate mirror eTLD+1 domains from anchor tags."""
    if not html:
        return []
    soup = BeautifulSoup(html, "lxml")
    mirrors: set[str] = set()
    for a in soup.find_all("a", href=True):
        href = str(a["href"]).strip()
        if not href.startswith(("http://", "https://")):
            continue
        text = (a.get_text(" ", strip=True) or "").lower()
        href_low = href.lower()
        if any(
            kw in text or kw in href_low
            for kw in ("alternatif", "mirror", "login", "daftar", "link", "vip", "rtp")
        ):
            dom = extract_etld_plus_one(href)
            if dom and dom != current_domain:
                mirrors.add(dom)
    return sorted(mirrors)


def extract_script_urls(html: str, base_url: str) -> list[str]:
    """Extract same-origin or JS script URLs for potential DEEP_SOURCEMAP probing."""
    if not html:
        return []
    soup = BeautifulSoup(html, "lxml")
    urls: list[str] = []
    for script in soup.find_all("script", src=True):
        src = str(script["src"]).strip()
        if src and ".js" in src.lower():
            urls.append(urljoin(base_url, src))
        if len(urls) >= 5:
            break
    return urls


def _get_tls_sans_sync(domain: str, timeout: float = 4.0) -> list[str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        with ssl.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return []
                sans = [val.lower() for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"]
                return sorted(set(sans))
    except Exception:
        return []


def _is_shared_san(san: str, patterns: list[str]) -> bool:
    s = san.lower().strip()
    return any(fnmatch.fnmatch(s, pat.lower()) for pat in patterns)


def _is_shared_ns(ns: str, suffixes: list[str]) -> bool:
    n = ns.lower().strip().rstrip(".")
    return any(n.endswith(suf.lower()) or suf.lower() in n for suf in suffixes)


_PUBLIC_MIRROR_IGNORE = {
    "wa.me",
    "whatsapp.com",
    "t.me",
    "telegram.me",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "twitter.com",
    "x.com",
    "tiktok.com",
    "google.com",
    "cloudflare.com",
    "bit.ly",
    "linktr.ee",
    "heylink.me",
    "pages.dev",
    "rebrand.ly",
    "tinyurl.com",
    "shorturl.at",
    "s.id",
    "cutt.ly",
    "vercel.app",
    "netlify.app",
}


class _UnionFind:
    def __init__(self, items: list[str]) -> None:
        self.parent = {x: x for x in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def select_seed_domain(members: list[DomainFingerprint]) -> DomainFingerprint:
    """Deterministically pick the strongest active seed_domain in a cluster."""

    def _score_key(fp: DomainFingerprint) -> tuple[float, str]:
        score = 0.0
        if fp.http_status == 200:
            score += 10.0
        if fp.has_open_deposit:
            score += 5.0
        if fp.payment_fingerprints:
            score += 4.0
        if fp.has_link_alt:
            score += 3.0
        score += float(fp.ai_confidence or 0.0)
        # Negative alphabetical domain for tie-breaking ascending
        return (score, fp.domain)

    # Sort descending by score, ascending by domain on tie
    return sorted(members, key=lambda fp: (-_score_key(fp)[0], fp.domain))[0]


def filter_signals_and_build_clusters(
    fingerprints: list[DomainFingerprint],
    *,
    stoplist: dict[str, Any] | None = None,
    min_domains: int = 3,
    min_signal_classes: int = 2,
    max_freq_ratio: float = 0.15,
) -> list[ClusterCandidate]:
    """Build disjoint operator clusters using stoplist + frequency cap + Union-Find."""
    sl = stoplist or load_stoplist()
    shared_favs = set(str(x) for x in sl.get("shared_favicon_mmh3", []))
    shared_trackers = set(str(x) for x in sl.get("shared_tracker_ids", []))
    shared_san_patterns = list(sl.get("shared_san_patterns", []))
    shared_ns_suffixes = list(sl.get("shared_ns_suffixes", []))

    by_domain: dict[str, DomainFingerprint] = {fp.domain: fp for fp in fingerprints}
    all_domains = sorted(by_domain.keys())
    total_domains = len(all_domains)
    if total_domains < min_domains:
        return []

    # 1. Extract unique operator signals (eligible for clustering edges) per domain
    #    Note: favicon_mmh3 is recorded as supporting content signal, NOT standalone edge key
    #    to avoid white-label template false positives (Gap #8).
    domain_unique_signals: dict[str, set[str]] = defaultdict(set)
    signal_doc_freq: Counter[str] = Counter()

    for dom in all_domains:
        fp = by_domain[dom]
        sigs: set[str] = set()

        for tid in fp.tracker_ids:
            if tid not in shared_trackers:
                sigs.add(f"tracker:{tid}")

        for san in fp.san_domains:
            san_clean = san.lower().lstrip("*.")
            if not _is_shared_san(san, shared_san_patterns) and san_clean != dom:
                # Cross-domain SAN pointing to another domain in dataset or shared cert
                sigs.add(f"san:{san.lower()}")

        for pfp in fp.payment_fingerprints:
            sigs.add(f"payment:{pfp}")

        for mirror in fp.mirror_links:
            if mirror != dom and mirror not in _PUBLIC_MIRROR_IGNORE:
                if mirror in by_domain:
                    pair = "|".join(sorted((dom, mirror)))
                    sigs.add(f"mirror:{pair}")
                sigs.add(f"mirror_target:{mirror}")

        domain_unique_signals[dom] = sigs
        for s in sigs:
            signal_doc_freq[s] += 1

    # 2. Apply dynamic frequency cap on signals across dataset (when dataset >= 10 domains)
    allowed_signals: set[str] = set()
    for sig, freq in signal_doc_freq.items():
        if freq < 2:
            continue
        if total_domains >= 10 and (freq / total_domains) > max_freq_ratio:
            continue
        allowed_signals.add(sig)

    # 3. Build inverted index signal -> domains and run Union-Find
    sig_to_domains: dict[str, list[str]] = defaultdict(list)
    for dom in all_domains:
        for sig in domain_unique_signals[dom]:
            if sig in allowed_signals:
                sig_to_domains[sig].append(dom)

    uf = _UnionFind(all_domains)
    for sig, doms in sig_to_domains.items():
        base = doms[0]
        for other in doms[1:]:
            uf.union(base, other)

    # 4. Collect connected components and enforce >= min_domains & >= min_signal_classes
    components: dict[str, list[DomainFingerprint]] = defaultdict(list)
    for dom in all_domains:
        components[uf.find(dom)].append(by_domain[dom])

    clusters: list[ClusterCandidate] = []
    for _, members in components.items():
        if len(members) < min_domains:
            continue

        # Determine independent signal classes & shared unique signals inside this cluster
        cluster_sig_counts: Counter[str] = Counter()
        for m in members:
            for sig in domain_unique_signals[m.domain]:
                if sig in allowed_signals:
                    cluster_sig_counts[sig] += 1

        shared_unique = sorted([s for s, c in cluster_sig_counts.items() if c >= 2])
        if not shared_unique:
            continue

        classes: set[str] = set()
        if any(s.startswith(("tracker:", "mirror:", "mirror_target:")) for s in shared_unique):
            classes.add("content_tracker")
        else:
            # Non-stoplist matching favicon across >=2 members counts as supporting content class
            fav_counts = Counter(
                m.favicon_mmh3 for m in members if m.favicon_mmh3 and m.favicon_mmh3 not in shared_favs
            )
            if any(c >= 2 for c in fav_counts.values()):
                classes.add("content_tracker")

        if any(s.startswith("san:") for s in shared_unique):
            classes.add("certificate_san")
        if any(s.startswith("payment:") for s in shared_unique):
            classes.add("payment")

        # Infrastructure supporting class: shared IP or exact same NS pair
        # (e.g., same Cloudflare account NS pair). Safe against white-label because
        # edges are strictly formed ONLY from unique operator signals above.
        ip_counts = Counter(m.ip_address for m in members if m.ip_address)
        ns_pairs = Counter(
            tuple(sorted(m.ns_records))
            for m in members
            if len(m.ns_records) >= 2
        )
        if any(c >= 2 for c in ip_counts.values()) or any(c >= 2 for c in ns_pairs.values()):
            classes.add("infrastructure")

        if len(classes) < min_signal_classes:
            continue

        seed = select_seed_domain(members)
        est_score = 4.0  # EVID_BASIC..EVID_FINGERPRINT baseline
        if len(members) >= 3:
            est_score += 3.0
        if len(members) >= 10:
            est_score += 3.0
        if len(classes) >= 2:
            est_score += 2.0
        if "payment" in classes:
            est_score += 4.0
        if any(m.has_link_alt for m in members):
            est_score += 2.0

        clusters.append(
            ClusterCandidate(
                seed_domain=seed.domain,
                tier="FACTORY",
                domains=sorted(members, key=lambda x: x.domain),
                signal_classes=sorted(classes),
                unique_signals=shared_unique[:30],
                estimated_score=min(20.0, est_score),
            )
        )

    clusters.sort(key=lambda c: (-c.estimated_score, -len(c.domains), c.seed_domain))
    rules = load_scoring_rules()
    flagship_limit = int(rules.get("full_point_cluster_limit", 4))
    for idx, cl in enumerate(clusters):
        cl.tier = "FLAGSHIP" if idx < flagship_limit else "FACTORY"
    return clusters


def _log_progress(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


async def _scan_single_domain(
    client: Any,
    row: dict[str, Any],
    semaphore: asyncio.Semaphore,
    *,
    per_domain_timeout: float = 22.0,
) -> tuple[str, DomainFingerprint | None]:
    domain = extract_etld_plus_one(row.get("root_domain") or row.get("normalized_url") or "")
    if not domain:
        return "invalid", None

    async with semaphore:
        try:
            return await asyncio.wait_for(
                _scan_single_domain_inner(client, row, domain),
                timeout=per_domain_timeout,
            )
        except asyncio.TimeoutError:
            return "timeout", None
        except Exception:
            return "error", None


async def _scan_single_domain_inner(
    client: Any,
    row: dict[str, Any],
    domain: str,
) -> tuple[str, DomainFingerprint | None]:
    base_url = f"https://{domain}/"
    probe = await safe_probe_range(client, base_url, max_bytes=262144)
    if probe.status_code == 0:
        return "dead", None
    if probe.block_reason:
        return "blocked", None
    if probe.status_code >= 400:
        return "http_err", None

    html = probe.text_preview
    if detect_block_or_captcha(probe.status_code, "", html, probe.final_url):
        return "blocked", None

    trackers = extract_trackers(html)
    payments = extract_payment_signals(html)
    mirrors = extract_mirror_links(html, domain)
    script_urls = extract_script_urls(html, probe.final_url)

    # Check /link-alternatif and /deposit lightly
    has_link_alt = "/link-alternatif" in html.lower() or len(mirrors) > 0
    has_open_deposit = False
    dep_probe = await safe_probe_range(client, f"https://{domain}/deposit", max_bytes=131072)
    if dep_probe.status_code == 200 and not dep_probe.block_reason:
        dep_pay = extract_payment_signals(dep_probe.text_preview)
        if dep_pay:
            has_open_deposit = True
            payments = sorted(set(payments) | set(dep_pay))

    # Favicon mmh3
    favicon_mmh3: str | None = None
    fav_probe = await safe_probe_range(client, f"https://{domain}/favicon.ico", max_bytes=65536)
    if fav_probe.status_code == 200 and fav_probe.raw_bytes:
        b64 = base64.encodebytes(fav_probe.raw_bytes)
        favicon_mmh3 = str(mmh3.hash(b64))

    # DNS & TLS SAN
    dns_info, sans = await asyncio.gather(
        run_dns_lookup(domain),
        asyncio.to_thread(_get_tls_sans_sync, domain, 4.0),
    )
    a_recs = dns_info.get("a_records", [])

    fp = DomainFingerprint(
        domain=domain,
        source_url_id=row.get("id"),
        http_status=probe.status_code,
        ai_confidence=row.get("ai_confidence"),
        favicon_mmh3=favicon_mmh3,
        tracker_ids=trackers,
        san_domains=sans,
        payment_fingerprints=payments,
        ns_records=dns_info.get("ns_records", []),
        ip_address=a_recs[0] if a_recs else None,
        mirror_links=mirrors,
        sourcemap_urls=script_urls,
        has_open_deposit=has_open_deposit,
        has_link_alt=has_link_alt,
    )
    return "alive", fp


async def probe_seed_exposures(client: Any, seed_fp: DomainFingerprint) -> dict[str, Any]:
    """Run passive read-only HEAD+Range probes for DEEP_* paths on seed_domain."""
    domain = seed_fp.domain
    exposures: dict[str, Any] = {}

    for item_code, path in _DEEP_PROBES:
        url = f"https://{domain}{path}"
        res = await safe_probe_range(client, url)
        val = validate_deep_finding(item_code, res.status_code, res.content_type, res.text_preview, url)
        if val.valid:
            exposures[item_code] = {
                "url": url,
                "status_code": res.status_code,
                "response_sha256": res.response_sha256,
                "redacted_excerpt": val.redacted_excerpt,
                "redaction_tags": val.redaction_tags,
            }

    # Probe JS sourceMappingURL / .js.map
    for js_url in seed_fp.sourcemap_urls[:3]:
        js_res = await safe_probe_range(client, js_url, max_bytes=32768)
        m = _SOURCEMAP_COMMENT_RE.search(js_res.text_preview)
        map_url = urljoin(js_url, m.group(1)) if m else f"{js_url}.map"
        map_res = await safe_probe_range(client, map_url)
        val = validate_deep_finding("DEEP_SOURCEMAP", map_res.status_code, map_res.content_type, map_res.text_preview, map_url)
        if val.valid:
            exposures["DEEP_SOURCEMAP"] = {
                "url": map_url,
                "status_code": map_res.status_code,
                "response_sha256": map_res.response_sha256,
                "redacted_excerpt": val.redacted_excerpt,
                "redaction_tags": val.redaction_tags,
            }
            break

    return exposures


def _persist_clusters_sync(clusters: list[ClusterCandidate]) -> int:
    saved = 0
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            for cl in clusters:
                cur.execute(
                    """
                    INSERT INTO h303_clusters (
                        seed_domain, tier, domain_count, signal_classes,
                        unique_signals, passive_exposures, estimated_score, status, updated_at
                    )
                    VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, 'DISCOVERED', NOW())
                    ON CONFLICT (seed_domain) DO UPDATE SET
                        tier = EXCLUDED.tier,
                        domain_count = EXCLUDED.domain_count,
                        signal_classes = EXCLUDED.signal_classes,
                        unique_signals = EXCLUDED.unique_signals,
                        passive_exposures = EXCLUDED.passive_exposures,
                        estimated_score = EXCLUDED.estimated_score,
                        updated_at = NOW()
                    RETURNING id;
                    """,
                    (
                        cl.seed_domain,
                        cl.tier,
                        len(cl.domains),
                        cl.signal_classes,
                        json.dumps(cl.unique_signals),
                        json.dumps(cl.passive_exposures),
                        cl.estimated_score,
                    ),
                )
                row = cur.fetchone()
                cluster_id = row["id"]

                for fp in cl.domains:
                    cur.execute(
                        """
                        INSERT INTO h303_cluster_domains (
                            cluster_id, domain, source_url_id, http_status, favicon_mmh3,
                            tracker_ids, san_domains, payment_fingerprints, ns_records, ip_address, asn
                        )
                        VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s)
                        ON CONFLICT (domain) DO NOTHING;
                        """,
                        (
                            cluster_id,
                            fp.domain,
                            fp.source_url_id,
                            fp.http_status,
                            fp.favicon_mmh3,
                            json.dumps(fp.tracker_ids),
                            json.dumps(fp.san_domains),
                            json.dumps(fp.payment_fingerprints),
                            json.dumps(fp.ns_records),
                            fp.ip_address,
                            fp.asn,
                        ),
                    )
                saved += 1
        conn.commit()
    return saved


async def run_cluster_miner(
    *,
    limit: int = 1000,
    concurrency: int = 15,
    timeout_seconds: float = 8.0,
    dry_run: bool = False,
) -> list[ClusterCandidate]:
    """Execute full Stage 1 mining pipeline with live stderr progress logging."""
    settings = get_settings()
    t0 = time.monotonic()
    _log_progress(f"[MINE] Mengambil domain READY_TO_SUBMIT dari Neon DB (limit={limit})...")
    rows = await fetch_ready_domains(limit=limit)
    total = len(rows)
    if not rows:
        _log_progress("[MINE] Tidak ada domain READY_TO_SUBMIT.")
        return []

    _log_progress(
        f"[MINE] Memindai {total} domain unik (concurrency={concurrency}, http_timeout={timeout_seconds}s)..."
    )
    sem = asyncio.Semaphore(concurrency)
    fingerprints: list[DomainFingerprint] = []
    stats: Counter[str] = Counter()
    done_count = 0
    last_log_t = t0

    async with build_async_client(timeout_seconds=timeout_seconds) as client:
        tasks = [
            asyncio.create_task(_scan_single_domain(client, r, sem, per_domain_timeout=timeout_seconds * 2.5))
            for r in rows
        ]
        for fut in asyncio.as_completed(tasks):
            try:
                status_tag, fp = await fut
            except Exception:
                status_tag, fp = "error", None
            done_count += 1
            stats[status_tag] += 1
            if fp is not None:
                fingerprints.append(fp)

            now_t = time.monotonic()
            if done_count % 25 == 0 or done_count == total or (now_t - last_log_t) >= 3.0:
                last_log_t = now_t
                _log_progress(
                    f"[MINE] Progress {done_count}/{total} | alive={stats['alive']} "
                    f"blocked={stats['blocked']} dead={stats['dead']} timeout={stats['timeout']} "
                    f"({now_t - t0:.1f}s)"
                )

        _log_progress(f"[MINE] Membentuk klaster disjoint dari {len(fingerprints)} domain aktif...")
        clusters = filter_signals_and_build_clusters(
            fingerprints,
            min_domains=settings.MIN_CLUSTER_DOMAINS,
            max_freq_ratio=settings.MAX_SIGNAL_FREQ_RATIO,
        )
        _log_progress(f"[MINE] Terbentuk {len(clusters)} klaster valid (probe DEEP_* dinonaktifkan sesuai CONTEXT.md).")

    if not dry_run and clusters:
        _log_progress(f"[MINE] Menyimpan {len(clusters)} klaster ke Neon DB...")
        await asyncio.to_thread(_persist_clusters_sync, clusters)
        for cl in clusters:
            await upsert_pipeline_run(cl.seed_domain, "MINE", "DONE")

    _log_progress(f"[MINE] Selesai dalam {time.monotonic() - t0:.1f}s ({len(clusters)} klaster).")
    return clusters


def main() -> None:
    parser = argparse.ArgumentParser(description="Hackathon 303 Cluster Miner (Passive, No AI)")
    parser.add_argument("--limit", type=int, default=1000, help="Maksimum domain READY_TO_SUBMIT dari `urls`")
    parser.add_argument("--concurrency", type=int, default=15, help="Jumlah koneksi paralel")
    parser.add_argument("--timeout", type=float, default=8.0, help="Timeout HTTP per request (detik)")
    parser.add_argument("--dry-run", action="store_true", help="Jalankan tanpa menulis ke tabel h303_*")
    args = parser.parse_args()

    async def _run() -> None:
        try:
            clusters = await run_cluster_miner(
                limit=args.limit,
                concurrency=args.concurrency,
                timeout_seconds=args.timeout,
                dry_run=args.dry_run,
            )
            summary = [
                {
                    "seed_domain": c.seed_domain,
                    "tier": c.tier,
                    "domains": len(c.domains),
                    "signal_classes": c.signal_classes,
                    "deep_hits": list(c.passive_exposures.keys()),
                    "estimated_score": c.estimated_score,
                }
                for c in clusters
            ]
            print(json.dumps({"cluster_count": len(clusters), "clusters": summary}, indent=2))
        finally:
            await close_pool()

    asyncio.run(_run())


if __name__ == "__main__":
    main()
