"""Modul 6: Independent Verifier (mensimulasikan agen penilai juri).

Menggunakan VERIFIER_USER_AGENT berbeda, klien bersih tanpa cookie, dan DNS publik
untuk memverifikasi ulang klaim AUTO sebelum submission agar terhindar dari [DQ].

Usage:
    python -m src.pipeline.06_independent_verifier --seed contohjudol.com
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any
from urllib.parse import urlparse

from src.config import get_settings, load_scoring_rules
from src.models.claims import ClaimsDetailDocument
from src.utils.http_client import build_async_client, safe_probe_range
from src.utils.osint_tools import run_dns_lookup
from src.utils.time_utils import is_within_max_age, now_wib_iso
from src.utils.verifier import build_verification_corpus, verify_exact_token


def _rewrite_base(url: str, seed_domain: str, override_base: str | None) -> str:
    if not override_base:
        return url
    parsed = urlparse(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return f"{override_base.rstrip('/')}{path}"


async def verify_cluster_independently(
    seed_domain: str,
    *,
    base_url: str | None = None,
    skip_dns: bool = False,
) -> dict[str, Any]:
    """Re-fetch and verify active AUTO claims using an independent client profile."""
    settings = get_settings()
    rules = load_scoring_rules()
    seed_dir = settings.evidence_dir / seed_domain
    detail_path = seed_dir / "claims_detail.json"
    claims_path = detail_path if detail_path.exists() else (seed_dir / "claims.json")
    if not claims_path.exists():
        raise FileNotFoundError(f"claims_detail.json / claims.json tidak ditemukan: {claims_path}")

    claims = ClaimsDetailDocument.model_validate_json(claims_path.read_text(encoding="utf-8"))
    age_valid = is_within_max_age(claims.found_at, settings.MAX_EVIDENCE_AGE_HOURS)

    dns_res: dict[str, Any] = {"nxdomain": False, "a_records": []}
    if not skip_dns:
        dns_res = await run_dns_lookup(seed_domain)

    auto_items = [it for it in claims.items if it.enabled and it.claim_class == "AUTO"]
    checked_urls: dict[str, Any] = {}
    checked_auto: list[str] = []
    failed_auto: list[dict[str, str]] = []

    async with build_async_client(user_agent=settings.VERIFIER_USER_AGENT) as client:
        for item in auto_items:
            target_url = _rewrite_base(item.source_url, seed_domain, base_url)
            if target_url not in checked_urls:
                cap = settings.MAX_PROBE_BYTES if item.item_code.startswith("DEEP_") else settings.MAX_HTML_BYTES
                checked_urls[target_url] = await safe_probe_range(client, target_url, max_bytes=cap)

            probe = checked_urls[target_url]
            if probe.status_code not in (200, 206) or probe.block_reason:
                failed_auto.append(
                    {
                        "item_code": item.item_code,
                        "reason": probe.block_reason or f"HTTP {probe.status_code} ({probe.error or 'unavailable'})",
                    }
                )
                continue

            # Build fresh corpus from independent probe
            corpus = build_verification_corpus(
                raw_http=probe.text_preview,
                extra_texts=[probe.final_url, seed_domain],
            )
            # Check key tokens from excerpt or domain
            anchor = item.evidence_excerpt[:40]
            if item.item_code in ("EVID_BASIC", "EVID_ACTIVE", "KLASTER_3", "KLASTER_10", "KLASTER_SIG2"):
                ok = probe.status_code in (200, 206)
            else:
                ok = verify_exact_token(corpus, anchor) or any(
                    len(tok) >= 5 and verify_exact_token(corpus, tok)
                    for tok in item.evidence_excerpt.split()
                )

            if ok:
                checked_auto.append(item.item_code)
            else:
                failed_auto.append(
                    {"item_code": item.item_code, "reason": "Anchor bukti tidak ditemukan pada respons independen"}
                )

    min_auto = int(rules.get("require_min_auto_items", 1))
    passed = (
        age_valid
        and not dns_res.get("nxdomain", False)
        and len(checked_auto) >= min_auto
    )

    return {
        "seed_domain": seed_domain,
        "passed": passed,
        "status": "VERIFIED" if passed else "REVERIFY_FAILED",
        "age_valid": age_valid,
        "nxdomain": bool(dns_res.get("nxdomain", False)),
        "checked_auto_items": checked_auto,
        "failed_auto_items": failed_auto,
        "verifier_user_agent": settings.VERIFIER_USER_AGENT,
        "verified_at": now_wib_iso(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Hackathon 303 Independent Verifier")
    parser.add_argument("--seed", type=str, required=True, help="Seed domain untuk diverifikasi ulang")
    parser.add_argument("--skip-dns", action="store_true", help="Lewati lookup DNS (untuk test lokal)")
    args = parser.parse_args()

    res = asyncio.run(verify_cluster_independently(args.seed, skip_dns=args.skip_dns))
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
