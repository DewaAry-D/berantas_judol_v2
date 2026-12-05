"""Modul 3: Ekstraktor AI (DeepSeek Uncensored via Netra), Cache SHA-256, Fallback & Verification Gate.

Usage:
    python -m src.pipeline.03_deepseek_analyzer --seed contohjudol.com
    python -m src.pipeline.03_deepseek_analyzer --tier FLAGSHIP --limit 4
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from openai import AsyncOpenAI

from src.config import get_settings, load_item_catalog, load_scoring_rules
from src.db import close_pool, get_sync_connection, upsert_pipeline_run
from src.models.claims import AiUsedMeta, ClaimItem, ClaimsDetailDocument, ClaimsDocument
from src.utils.rate_limiter import call_with_rate_limit, get_netra_bucket
from src.utils.redactor import redact_text
from src.utils.time_utils import now_wib_iso
from src.utils.verifier import (
    build_verification_corpus,
    verify_claim_items,
    verify_narrative_grounding,
)

_JUDOL_KEYWORDS = (
    "slot",
    "gacor",
    "togel",
    "casino",
    "sbobet",
    "maxwin",
    "scatter",
    "deposit",
    "withdraw",
    "rtp",
    "judi",
    "bandar",
)

_BANK_PAIR_RE = re.compile(
    r"(?i)\b(bca|bri|bni|mandiri|cimb|bsi|danamon|permata)\b[^0-9]{0,50}(\d[\d\s-]{6,18}\d)"
)
_EWALLET_PAIR_RE = re.compile(
    r"(?i)\b(dana|ovo|gopay|shopeepay|linkaja)\b[^0-9]{0,50}((?:\+?62|0)8[\d\s-]{7,13}\d)"
)
_TRACKER_RE = re.compile(r"\b(?:G-[A-Z0-9]{6,14}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{5,10}|ca-pub-\d{10,20})\b")
# Ketat: hanya klaim lisensi/legalitas spesifik (bukan kata umum 'resmi')
_LEGAL_CLAIM_RE = re.compile(
    r"(?i)\b(pagcor|bmm\s*testlabs|curacao|gaming\s*labs|isle\s*of\s*man|mga\s+license|18\+\s*(?:only|bertanggung\s*jawab|responsible))\b"
)


def _build_input_digest(dump: dict[str, Any], cluster_domains: list[str]) -> tuple[str, str]:
    """Create compact redacted text payload for AI and compute its SHA-256 cache key."""
    raw_http = dump.get("raw_http", {})
    home_txt = (raw_http.get("home") or {}).get("text", "")[:6000]
    dep_txt = (raw_http.get("deposit") or {}).get("text", "")[:4000]
    link_txt = (raw_http.get("linkalt") or {}).get("text", "")[:3000]
    terms_txt = (raw_http.get("terms") or {}).get("text", "")[:3000]
    xhr_txt = json.dumps(dump.get("xhr_json", []), ensure_ascii=False)[:4000]
    qris_txt = json.dumps(dump.get("qris_results", []), ensure_ascii=False)[:1500]
    deep_txt = json.dumps(dump.get("passive_exposures", {}), ensure_ascii=False)[:2500]

    combined, _ = redact_text(
        json.dumps(
            {
                "seed_domain": dump.get("seed_domain"),
                "cluster_domains": cluster_domains,
                "home": home_txt,
                "deposit": dep_txt,
                "linkalt": link_txt,
                "terms": terms_txt,
                "xhr": xhr_txt,
                "qris": qris_txt,
                "deep": deep_txt,
            },
            ensure_ascii=False,
        ),
        redact_pii=True,
    )
    digest = hashlib.sha256(combined.encode("utf-8")).hexdigest()
    return digest, combined


def _deterministic_candidates(
    seed_domain: str,
    dump: dict[str, Any],
    cluster_domains: list[str],
    signal_classes: list[str],
) -> tuple[list[dict[str, Any]], str]:
    """Build deterministic baseline candidates from raw HTTP, DOM, XHR, QRIS, and DEEP_*."""
    catalog = load_item_catalog()
    raw_http = dump.get("raw_http", {})
    home = raw_http.get("home") or {}
    home_sha = home.get("response_sha256") or hashlib.sha256(b"").hexdigest()
    home_url = home.get("final_url") or f"https://{seed_domain}/"
    home_text = home.get("text", "")
    rendered_all = "\n".join((dump.get("rendered_dom") or {}).values())
    xhr_str = json.dumps(dump.get("xhr_json") or [], ensure_ascii=False)
    full_text = f"{home_text}\n{rendered_all}\n{xhr_str}"

    candidates: list[dict[str, Any]] = []

    def _add(
        code: str,
        excerpt: str,
        *,
        anchor: str | None = None,
        url: str | None = None,
        sha: str | None = None,
        provider: str | None = None,
        account: str | None = None,
    ) -> None:
        if code not in catalog:
            return
        spec = catalog[code]
        safe_excerpt, _ = redact_text(excerpt, redact_pii=True)
        candidates.append(
            {
                "item_code": code,
                "claim_class": spec["claim_class"],
                "points": spec["points"],
                "enabled": True,
                "evidence_page": spec["default_evidence_page"],
                "evidence_excerpt": " ".join(safe_excerpt.split())[:280],
                "evidence_anchor": anchor or safe_excerpt[:80],
                "source_url": url or home_url,
                "repro_command": f"curl.exe -sSI {url or home_url}",
                "response_sha256": sha or home_sha,
                "provider": provider,
                "account_number": account,
            }
        )

    # A.1 Bukti Dasar
    if home.get("status_code") in (200, 206):
        _add("EVID_BASIC", f"Halaman utama {seed_domain} aktif (HTTP {home.get('status_code')}).", anchor=seed_domain)
        _add("EVID_ACTIVE", f"Status aktif HTTP {home.get('status_code')} terkonfirmasi curl/DNS pada {home_url}.", anchor=seed_domain)

    kw_hits = [kw for kw in _JUDOL_KEYWORDS if kw in full_text.lower()]
    if kw_hits:
        _add("EVID_KEYWORD", f"Kata kunci judol terdeteksi: {', '.join(kw_hits[:6])}.", anchor=kw_hits[0])

    trackers = sorted(set(_TRACKER_RE.findall(full_text)))
    if trackers:
        _add("EVID_FINGERPRINT", f"Sidik jari tracker: {', '.join(trackers[:4])}.", anchor=trackers[0])
        _add("ADS_NETWORK", f"Jaringan pelacak iklan aktif: {', '.join(trackers[:4])}.", anchor=trackers[0])

    linkalt = raw_http.get("linkalt") or {}
    if linkalt.get("status_code") == 200 or "link-alternatif" in full_text.lower():
        _add(
            "LINK_ALT",
            f"Halaman link alternatif terdeteksi pada {seed_domain}.",
            anchor="link alternatif" if "link alternatif" in full_text.lower() else "link-alternatif",
            url=linkalt.get("final_url") or f"https://{seed_domain}/link-alternatif",
            sha=linkalt.get("response_sha256") or home_sha,
        )

    # A.2 Klaster
    if len(signal_classes) >= 2:
        _add("KLASTER_SIG2", f"Klaster memiliki {len(signal_classes)} kelas sinyal: {', '.join(signal_classes)}.", anchor=seed_domain)
    if len(cluster_domains) >= 3:
        _add("KLASTER_3", f"Klaster berisi {len(cluster_domains)} domain aktif termasuk {seed_domain}.", anchor=seed_domain)
    if len(cluster_domains) >= 10:
        _add("KLASTER_10", f"Klaster besar mencakup {len(cluster_domains)} domain operator.", anchor=seed_domain)

    # A.3 DEEP_* dinonaktifkan sesuai CONTEXT.md (tidak diterima situs)

    # A.4 Pembayaran & Legal
    dep_url = (raw_http.get("deposit") or {}).get("final_url") or f"https://{seed_domain}/deposit"
    dep_sha = (raw_http.get("deposit") or {}).get("response_sha256") or home_sha
    bank_match = _BANK_PAIR_RE.search(full_text)
    if bank_match:
        bank_name, acct = bank_match.group(1).upper(), re.sub(r"\D+", "", bank_match.group(2))
        _add(
            "PAY_BANK",
            f"Rekening bank publik {bank_name} {acct} ditemukan pada halaman deposit/XHR.",
            provider=bank_name,
            account=acct,
            url=dep_url,
            sha=dep_sha,
        )
    ew_match = _EWALLET_PAIR_RE.search(full_text)
    if ew_match:
        ew_name, acct = ew_match.group(1).upper(), re.sub(r"\D+", "", ew_match.group(2))
        _add(
            "PAY_EWALLET",
            f"Akun e-wallet publik {ew_name} {acct} ditemukan pada halaman deposit/XHR.",
            provider=ew_name,
            account=acct,
            url=dep_url,
            sha=dep_sha,
        )
    for qris in dump.get("qris_results") or []:
        nmid = qris.get("nmid")
        if nmid:
            _add(
                "PAY_QRIS",
                f"QRIS NMID {nmid} ({qris.get('merchant_name') or 'Merchant'}) ter-decode.",
                anchor=nmid,
                account=nmid,
                url=dep_url,
                sha=dep_sha,
            )
            break

    legal_m = _LEGAL_CLAIM_RE.search(full_text)
    if legal_m:
        # Ekstrak kutipan persis di sekitar match dari HTML mentah agar bebas [KOREKSI]
        m_start = max(0, legal_m.start() - 40)
        m_end = min(len(full_text), legal_m.end() + 80)
        raw_snippet = re.sub(r"<[^>]+>", " ", full_text[m_start:m_end])
        clean_snippet = " ".join(raw_snippet.split())[:200]
        if len(clean_snippet) >= 12:
            _add(
                "LEGAL_CLAIM",
                f"Kutipan klaim legalitas ({legal_m.group(1)}): \"{clean_snippet}\"",
                anchor=legal_m.group(1),
            )

    summary = (
        f"Klaster {seed_domain} mencakup {len(cluster_domains)} domain dengan kelas sinyal "
        f"{', '.join(signal_classes) or 'independen'}."
    )
    return candidates, summary


def _deterministic_abuse_draft(seed_domain: str, dump: dict[str, Any], cluster_domains: list[str]) -> str:
    osint = dump.get("osint") or {}
    dns_info = osint.get("dns") or {}
    urlscan = dump.get("urlscan") or {}
    ts = now_wib_iso()
    domains_preview = ", ".join(cluster_domains[:10])
    return (
        f"=== ENGLISH ABUSE REPORT (Registrar / Hosting / Cloudflare) ===\n"
        f"Subject: Illegal Online Gambling Network Report - {seed_domain}\n"
        f"Observed At: {ts}\n"
        f"Seed Domain: {seed_domain}\n"
        f"Cluster Domains: {domains_preview}\n"
        f"DNS A Records: {', '.join(dns_info.get('a_records', [])) or 'N/A'}\n"
        f"DNS NS Records: {', '.join(dns_info.get('ns_records', [])) or 'N/A'}\n"
        f"Archive Permalink: {urlscan.get('permalink') or 'N/A'}\n\n"
        f"Dear Abuse Team,\n"
        f"We are reporting {seed_domain} and its linked mirror domains for operating illegal online gambling "
        f"targeting Indonesian users. Passive read-only technical evidence has been preserved.\n\n"
        f"=== ADUAN KONTEN INDONESIA (Komdigi / Otoritas) ===\n"
        f"Subjek: Laporan Klaster Situs Judi Online - {seed_domain}\n"
        f"Waktu Observasi: {ts}\n"
        f"Domain Utama & Mirror: {domains_preview}\n"
        f"Bukti Arsip: {urlscan.get('permalink') or 'Terlampir pada dossier.pdf'}\n"
    )


async def _call_netra_prompts(
    seed_domain: str,
    payload_text: str,
    dump: dict[str, Any],
    cluster_domains: list[str],
) -> tuple[dict[str, Any], str, int]:
    settings = get_settings()
    client = AsyncOpenAI(api_key=settings.NETRA_API_KEY, base_url=settings.NETRA_BASE_URL)
    bucket = get_netra_bucket()

    prompt_1 = (
        "Anda adalah analis forensik OSINT pasif untuk Hackathon 303. "
        "Ekstrak HANYA fakta yang tertulis eksplisit di JSON bukti berikut (DILARANG mengarang nomor rekening, "
        "NMID, atau domain yang tidak ada di input). Balas JSON valid dengan skema:\n"
        '{"executive_summary": "...", "findings": [{"item_code": "PAY_BANK|PAY_EWALLET|PAY_QRIS|PAY_VA|'
        'LEGAL_CLAIM|LEGAL_INCONSISTENT|ADS_NETWORK|ADS_AUDIT|ADS_STORE|ADS_REDIRECT",'
        '"provider": null, "account_number": null, "evidence_anchor": "...", "evidence_excerpt": "...", "source_url": "..."}]}\n\n'
        f"INPUT BUKTI:\n{payload_text[:14000]}"
    )

    async def _call_p1() -> str:
        resp = await client.chat.completions.create(
            model=settings.NETRA_MODEL,
            messages=[{"role": "user", "content": prompt_1}],
            temperature=0.1,
            max_tokens=1400,
        )
        return resp.choices[0].message.content or "{}"

    raw_p1 = await call_with_rate_limit(bucket, _call_p1)
    cleaned_json = raw_p1.strip()
    if cleaned_json.startswith("```"):
        cleaned_json = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned_json, flags=re.DOTALL).strip()
    ai_parsed = json.loads(cleaned_json)

    prompt_2 = (
        f"Buatkan 2 draf laporan abuse singkat dan faktual untuk klaster judol {seed_domain} "
        f"(domain terkait: {', '.join(cluster_domains[:8])}, waktu: {now_wib_iso()}). "
        "Bagian 1: Bahasa Inggris untuk Registrar/Cloudflare/Hosting. "
        "Bagian 2: Bahasa Indonesia untuk Aduan Konten Komdigi. "
        f"Data OSINT: {json.dumps(dump.get('osint', {}), ensure_ascii=False)[:2500]}"
    )

    async def _call_p2() -> str:
        resp = await client.chat.completions.create(
            model=settings.NETRA_MODEL,
            messages=[{"role": "user", "content": prompt_2}],
            temperature=0.2,
            max_tokens=1000,
        )
        return resp.choices[0].message.content or ""

    abuse_draft = await call_with_rate_limit(bucket, _call_p2)
    return ai_parsed, abuse_draft, 2


def _has_real_netra_key(key: str) -> bool:
    return bool(key and "replace-with-your-key" not in key and len(key) > 10)


async def analyze_cluster(
    seed_domain: str,
    *,
    cluster_domains: list[str] | None = None,
    signal_classes: list[str] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Analyze collected cluster evidence, run AI/fallback + cache + Exact-Match Gate, write claims.json."""
    settings = get_settings()
    seed_dir = settings.evidence_dir / seed_domain
    dump_path = seed_dir / "raw" / "http_osint_dump.json"
    if not dump_path.exists():
        raise FileNotFoundError(f"http_osint_dump.json tidak ditemukan untuk {seed_domain}: {dump_path}")

    dump = json.loads(dump_path.read_text(encoding="utf-8"))
    domains = sorted(set(cluster_domains or [seed_domain]))
    if seed_domain not in domains:
        domains.insert(0, seed_domain)
    sig_classes = list(signal_classes or ["content_tracker", "infrastructure"])

    digest, payload_text = _build_input_digest(dump, domains)
    cache_dir = seed_dir / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file = cache_dir / f"ai_result_{digest}.json"

    prompt_count = 0
    fallback_used = False
    cache_hit = False
    ai_parsed: dict[str, Any] = {}
    abuse_draft = ""

    if settings.AI_CACHE_ENABLED and cache_file.exists() and not force:
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        ai_parsed = cached.get("ai_parsed", {})
        abuse_draft = cached.get("abuse_draft", "")
        fallback_used = bool(cached.get("fallback_used", False))
        cache_hit = True
    elif _has_real_netra_key(settings.NETRA_API_KEY):
        try:
            ai_parsed, abuse_draft, prompt_count = await _call_netra_prompts(
                seed_domain, payload_text, dump, domains
            )
            if settings.AI_CACHE_ENABLED:
                cache_file.write_text(
                    json.dumps(
                        {"ai_parsed": ai_parsed, "abuse_draft": abuse_draft, "fallback_used": False},
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                )
        except Exception:
            if not settings.AI_FALLBACK_DETERMINISTIC:
                raise
            fallback_used = True
    else:
        if not settings.AI_FALLBACK_DETERMINISTIC:
            raise RuntimeError("NETRA_API_KEY tidak dikonfigurasi dan AI_FALLBACK_DETERMINISTIC=false")
        fallback_used = True

    if fallback_used:
        abuse_draft = abuse_draft or _deterministic_abuse_draft(seed_domain, dump, domains)

    # Merge deterministic baseline + AI findings (AI findings checked strictly by Gate)
    catalog = load_item_catalog()
    det_items, det_summary = _deterministic_candidates(seed_domain, dump, domains, sig_classes)

    ai_items_norm: list[dict[str, Any]] = []
    home_sha = ((dump.get("raw_http") or {}).get("home") or {}).get("response_sha256") or hashlib.sha256(b"").hexdigest()
    for raw_it in ai_parsed.get("findings", []) or []:
        code = str(raw_it.get("item_code", "")).strip()
        if code.startswith("DEEP_") or code not in catalog:
            continue
        spec = catalog[code]
        excerpt, _ = redact_text(str(raw_it.get("evidence_excerpt") or raw_it.get("evidence_anchor") or code), redact_pii=True)
        ai_items_norm.append(
            {
                "item_code": code,
                "claim_class": spec["claim_class"],
                "points": spec["points"],
                "enabled": True,
                "evidence_page": spec["default_evidence_page"],
                "evidence_excerpt": " ".join(excerpt.split())[:280],
                "evidence_anchor": str(raw_it.get("evidence_anchor") or excerpt)[:120],
                "source_url": str(raw_it.get("source_url") or f"https://{seed_domain}/"),
                "repro_command": f"curl.exe -sSI {raw_it.get('source_url') or f'https://{seed_domain}/'}",
                "response_sha256": home_sha,
                "provider": raw_it.get("provider"),
                "account_number": raw_it.get("account_number"),
            }
        )

    # Combine: keep deterministic items + AI items not already covered
    merged_by_code: dict[str, dict[str, Any]] = {}
    for it in det_items + ai_items_norm:
        if it["item_code"] not in merged_by_code:
            merged_by_code[it["item_code"]] = it

    raw_texts = [v.get("text", "") for v in (dump.get("raw_http") or {}).values()]
    raw_urls = [v.get("final_url", "") for v in (dump.get("raw_http") or {}).values() if v.get("final_url")]
    dom_texts = "\n".join((dump.get("rendered_dom") or {}).values())
    extra_texts = [
        *raw_urls,
        json.dumps(dump.get("qris_results") or [], ensure_ascii=False),
        json.dumps(dump.get("passive_exposures") or {}, ensure_ascii=False),
        json.dumps(dump.get("osint") or {}, ensure_ascii=False),
    ]
    corpus = build_verification_corpus(
        raw_http=raw_texts,
        rendered_dom=dom_texts,
        xhr_json_list=dump.get("xhr_json") or [],
        extra_texts=extra_texts,
    )

    ai_summary_raw = str(ai_parsed.get("executive_summary") or det_summary)
    ai_summary_redacted, _ = redact_text(ai_summary_raw, redact_pii=True)

    allowed_facts = set(domains) | {seed_domain}
    gate_res = verify_claim_items(
        list(merged_by_code.values()),
        corpus,
        ai_narrative=ai_summary_redacted,
        allowed_facts=allowed_facts,
    )

    # If AI narrative introduced ungrounded entities, fall back to deterministic summary
    final_summary = ai_summary_redacted
    if not gate_res["narrative_grounded"]:
        ok_det, _ = verify_narrative_grounding(det_summary, corpus, allowed_facts)
        final_summary = det_summary if ok_det else f"Klaster {seed_domain} ({len(domains)} domain)."

    verified_items: list[ClaimItem] = []
    for vit in gate_res["verified_items"]:
        verified_items.append(
            ClaimItem(
                item_code=vit["item_code"],
                claim_class=vit["claim_class"],
                points=vit["points"],
                enabled=True,
                evidence_page=vit["evidence_page"],
                evidence_excerpt=vit["evidence_excerpt"],
                source_url=vit["source_url"],
                repro_command=vit["repro_command"],
                response_sha256=vit["response_sha256"],
                verified_by_gate=True,
                ref_id=vit.get("ref_id"),
            )
        )

    rules = load_scoring_rules()
    cap = int(rules["cluster_cap_points"])
    raw_points = sum(i.points for i in verified_items if i.enabled)
    capped_points = min(cap, raw_points)

    found_at_str = ((dump.get("clock") or {}).get("wib")) or now_wib_iso()
    sub_id = f"H303-{seed_domain.replace('.', '-').upper()[:24]}"

    detail_doc = ClaimsDetailDocument(
        schema_version="1.0",
        submission_id=sub_id,
        seed_domain=seed_domain,
        category_claim="judol",
        found_at=found_at_str,
        vantage_point=dump.get("vantage_point") or settings.VANTAGE_POINT_LABEL,
        user_agent=dump.get("user_agent") or settings.DEFAULT_USER_AGENT,
        ai_used=AiUsedMeta(
            provider="Netra",
            base_url=settings.NETRA_BASE_URL,
            model=settings.NETRA_MODEL,
            prompt_count=prompt_count,
            zero_data_retention=True,
            fallback_used=fallback_used,
        ),
        cluster_domains=domains,
        signal_classes=sig_classes,
        estimated_points_raw=raw_points,
        estimated_points_capped=capped_points,
        items=verified_items,
    )

    portal_doc = detail_doc.to_portal_claims(
        team=settings.TEAM_NAME,
        contact=settings.TEAM_CONTACT_EMAIL,
        tools_used=["curl", "dnspython", "playwright", "rdap", "mmh3"],
    )

    analysis_payload = {
        "seed_domain": seed_domain,
        "input_sha256": digest,
        "cache_hit": cache_hit,
        "fallback_used": fallback_used,
        "prompt_count": prompt_count,
        "executive_summary": final_summary,
        "narrative_grounded": gate_res["narrative_grounded"],
        "ungrounded_entities": gate_res["ungrounded_entities"],
        "dropped_unverified_claims": gate_res["dropped_items"],
    }

    (seed_dir / "analysis.json").write_text(
        json.dumps(analysis_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (seed_dir / "claims_detail.json").write_text(
        detail_doc.model_dump_json(indent=2), encoding="utf-8"
    )
    (seed_dir / "claims.json").write_text(
        portal_doc.model_dump_json(indent=2, exclude_none=True), encoding="utf-8"
    )
    (seed_dir / "abuse_draft.txt").write_text(abuse_draft, encoding="utf-8")

    return {
        "seed_domain": seed_domain,
        "claims_count": len(verified_items),
        "dropped_count": len(gate_res["dropped_items"]),
        "points_capped": capped_points,
        "cache_hit": cache_hit,
        "fallback_used": fallback_used,
        "claims_doc": detail_doc,
        "portal_claims_doc": portal_doc,
    }


def _load_clusters_for_analysis_sync(
    *,
    seed: str | None,
    tier: str | None,
    limit: int,
    force: bool,
) -> list[dict[str, Any]]:
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            if seed:
                cur.execute(
                    "SELECT id, seed_domain, tier, signal_classes FROM h303_clusters WHERE seed_domain = %s;",
                    (seed,),
                )
                row = cur.fetchone()
                if not row:
                    return [{"id": None, "seed_domain": seed, "signal_classes": ["content_tracker", "infrastructure"], "domains": [seed]}]
                cur.execute("SELECT domain FROM h303_cluster_domains WHERE cluster_id = %s ORDER BY domain;", (row["id"],))
                doms = [r["domain"] for r in cur.fetchall()] or [seed]
                return [{"id": row["id"], "seed_domain": seed, "signal_classes": row["signal_classes"], "domains": doms}]

            cur.execute(
                """
                SELECT c.id, c.seed_domain, c.tier, c.signal_classes
                FROM h303_clusters c
                LEFT JOIN h303_pipeline_runs r
                  ON r.seed_domain = c.seed_domain AND r.stage = 'ANALYZE'
                WHERE c.status IN ('COLLECTED', 'ANALYZED', 'BUILT')
                  AND (%s::text IS NULL OR c.tier = %s)
                  AND (%s IS TRUE OR r.status IS DISTINCT FROM 'DONE')
                ORDER BY CASE WHEN c.tier = 'FLAGSHIP' THEN 0 ELSE 1 END, c.estimated_score DESC
                LIMIT %s;
                """,
                (tier, tier, force, limit),
            )
            clusters = list(cur.fetchall())
            out = []
            for c in clusters:
                cur.execute("SELECT domain FROM h303_cluster_domains WHERE cluster_id = %s ORDER BY domain;", (c["id"],))
                doms = [r["domain"] for r in cur.fetchall()] or [c["seed_domain"]]
                out.append({"id": c["id"], "seed_domain": c["seed_domain"], "tier": c["tier"], "signal_classes": c["signal_classes"], "domains": doms})
            return out


def _persist_submission_draft_sync(
    cluster_id: int,
    tier: str,
    detail_doc: ClaimsDetailDocument,
    portal_doc: ClaimsDocument,
    local_dir: Path,
) -> None:
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE h303_clusters SET status = 'ANALYZED', updated_at = NOW() WHERE id = %s;", (cluster_id,))
            cur.execute(
                """
                INSERT INTO h303_submissions (
                    cluster_id, submission_code, seed_domain, tier, category_claim,
                    claims_json, local_dir, status, found_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, 'DRAFT', %s, NOW())
                ON CONFLICT (cluster_id) DO UPDATE SET
                    claims_json = EXCLUDED.claims_json,
                    local_dir = EXCLUDED.local_dir,
                    updated_at = NOW();
                """,
                (
                    cluster_id,
                    portal_doc.submission_id,
                    portal_doc.seed_domain,
                    tier,
                    portal_doc.category_claim,
                    portal_doc.model_dump_json(exclude_none=True),
                    str(local_dir),
                    detail_doc.found_at,
                ),
            )
        conn.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Hackathon 303 DeepSeek Analyzer & Verification Gate")
    parser.add_argument("--seed", type=str, default=None, help="Seed domain spesifik")
    parser.add_argument("--tier", type=str, default=None, choices=["FLAGSHIP", "FACTORY"], help="Filter tier")
    parser.add_argument("--limit", type=int, default=10, help="Jumlah klaster per batch")
    parser.add_argument("--force", action="store_true", help="Abaikan cache dan jalankan ulang")
    args = parser.parse_args()

    async def _run() -> None:
        settings = get_settings()
        try:
            print(f"[ANALYZE] Memuat target (seed={args.seed}, tier={args.tier}, limit={args.limit})...", file=sys.stderr, flush=True)
            targets = await asyncio.to_thread(
                _load_clusters_for_analysis_sync,
                seed=args.seed,
                tier=args.tier,
                limit=args.limit,
                force=args.force,
            )
            if not targets:
                print(
                    f"[ANALYZE] Tidak ada klaster berstatus COLLECTED/ANALYZED/BUILT (tier={args.tier}). "
                    "Pastikan 01_cluster_miner dan 02_evidence_collector sudah berhasil dijalankan.",
                    file=sys.stderr,
                    flush=True,
                )
            summary = []
            for idx, t in enumerate(targets, start=1):
                sd = t["seed_domain"]
                cid = t.get("id")
                print(f"[ANALYZE] ({idx}/{len(targets)}) Menganalisis: {sd} (Netra/Cache/Gate)...", file=sys.stderr, flush=True)
                await upsert_pipeline_run(sd, "ANALYZE", "RUNNING", cluster_id=cid)
                try:
                    res = await analyze_cluster(
                        sd,
                        cluster_domains=t["domains"],
                        signal_classes=t["signal_classes"],
                        force=args.force,
                    )
                    if cid:
                        await asyncio.to_thread(
                            _persist_submission_draft_sync,
                            cid,
                            t.get("tier", "FACTORY"),
                            res["claims_doc"],
                            res["portal_claims_doc"],
                            settings.evidence_dir / sd,
                        )
                    await upsert_pipeline_run(sd, "ANALYZE", "DONE", cluster_id=cid)
                    print(
                        f"[ANALYZE] ({idx}/{len(targets)}) Selesai: {sd} | claims={res['claims_count']} "
                        f"dropped={res['dropped_count']} poin={res['points_capped']} cache={res['cache_hit']} fallback={res['fallback_used']}",
                        file=sys.stderr,
                        flush=True,
                    )
                    summary.append(
                        {
                            "seed_domain": sd,
                            "claims_count": res["claims_count"],
                            "dropped_count": res["dropped_count"],
                            "points_capped": res["points_capped"],
                            "cache_hit": res["cache_hit"],
                            "fallback_used": res["fallback_used"],
                        }
                    )
                except Exception as exc:
                    await upsert_pipeline_run(sd, "ANALYZE", "FAILED", cluster_id=cid, error_message=str(exc))
                    print(f"[ANALYZE] ({idx}/{len(targets)}) GAGAL: {sd} | {exc}", file=sys.stderr, flush=True)
                    summary.append({"seed_domain": sd, "status": "FAILED", "error": str(exc)})
            print(json.dumps(summary, indent=2))
        finally:
            await close_pool()

    asyncio.run(_run())


if __name__ == "__main__":
    main()
