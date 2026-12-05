"""Modul 5: Submit Queue Manager — Guard Cooldown 5 Menit, Batas 5x Update & Packaging ZIP.

Usage:
    python -m src.pipeline.05_submit_manager --status
    python -m src.pipeline.05_submit_manager --package contohjudol.com
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import get_settings
from src.db import close_pool, get_sync_connection
from src.models.claims import ClaimsDetailDocument, ClaimsDocument
from src.utils.pdf_validator import validate_dossier_pdf
from src.utils.time_utils import is_within_max_age, now_utc

verifier = importlib.import_module("src.pipeline.06_independent_verifier")


def check_submit_cooldown(
    last_submitted_at: datetime | None,
    cooldown_seconds: int = 300,
    *,
    now: datetime | None = None,
) -> tuple[bool, int]:
    """Check whether global 5-minute submission cooldown has elapsed."""
    if last_submitted_at is None:
        return True, 0
    ref_now = (now or now_utc()).astimezone(timezone.utc)
    last_utc = last_submitted_at.astimezone(timezone.utc)
    elapsed = (ref_now - last_utc).total_seconds()
    if elapsed >= cooldown_seconds:
        return True, 0
    return False, int(cooldown_seconds - elapsed + 0.999)


def check_update_quota(update_count: int, max_updates: int = 5) -> tuple[bool, int]:
    """Check whether idempotent evidence update quota (< 5) still has remaining slots."""
    remaining = max_updates - int(update_count)
    return remaining > 0, max(0, remaining)


def package_submission_zip(seed_domain: str, out_zip: Path | None = None) -> Path:
    """Validate claims.json & 10-page dossier.pdf, then bundle submission_<seed>.zip."""
    settings = get_settings()
    seed_dir = settings.evidence_dir / seed_domain
    pdf_path = seed_dir / "dossier.pdf"
    claims_path = seed_dir / "claims.json"
    detail_path = seed_dir / "claims_detail.json"

    if not claims_path.exists():
        raise FileNotFoundError(f"claims.json tidak ditemukan: {claims_path}")
    if claims_path.stat().st_size > 65536:
        raise ValueError(f"Ukuran claims.json ({claims_path.stat().st_size} bytes) melebihi batas 64 KB.")
    if not pdf_path.exists():
        raise FileNotFoundError(f"dossier.pdf tidak ditemukan: {pdf_path}")

    ClaimsDocument.model_validate_json(claims_path.read_text(encoding="utf-8"))
    detail_src = detail_path if detail_path.exists() else claims_path
    claims = ClaimsDetailDocument.model_validate_json(detail_src.read_text(encoding="utf-8"))
    claims.validate_ready_for_submission()

    if not is_within_max_age(claims.found_at, settings.MAX_EVIDENCE_AGE_HOURS):
        raise ValueError(
            f"Bukti {seed_domain} sudah melewati batas umur {settings.MAX_EVIDENCE_AGE_HOURS} jam; wajib re-collect/reverify."
        )

    pdf_res = validate_dossier_pdf(pdf_path, claims, require_full_page2_json=True)
    if not pdf_res.valid:
        raise ValueError(f"dossier.pdf tidak valid: {'; '.join(pdf_res.errors)}")

    zip_path = out_zip or (seed_dir / f"submission_{seed_domain}.zip")
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(pdf_path, arcname="dossier.pdf")
        zf.write(claims_path, arcname="claims.json")
    return zip_path


async def run_pre_submit_checks(seed_domain: str, *, skip_dns: bool = False) -> dict[str, Any]:
    """Run age check, PDF validation, claims validation, and independent verification."""
    zip_path = package_submission_zip(seed_domain)
    verify_res = await verifier.verify_cluster_independently(seed_domain, skip_dns=skip_dns)
    return {
        "seed_domain": seed_domain,
        "zip_path": str(zip_path),
        "independent_verification": verify_res,
        "ready_to_submit": bool(verify_res["passed"]),
    }


def get_queue_status_sync() -> list[dict[str, Any]]:
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT seed_domain, tier, status, human_qa_passed, update_count, max_updates,
                       portal_submission_id, found_at, submitted_at, next_eligible_submit_at
                FROM h303_submissions
                ORDER BY CASE WHEN tier = 'FLAGSHIP' THEN 0 ELSE 1 END, id ASC;
                """
            )
            return list(cur.fetchall())


def main() -> None:
    parser = argparse.ArgumentParser(description="Hackathon 303 Submit Queue Manager")
    parser.add_argument("--status", action="store_true", help="Tampilkan status antrean submission")
    parser.add_argument("--package", type=str, default=None, help="Validasi & buat ZIP untuk seed domain")
    args = parser.parse_args()

    async def _run() -> None:
        try:
            if args.package:
                res = await run_pre_submit_checks(args.package)
                print(json.dumps(res, indent=2, default=str))
            else:
                rows = await asyncio.to_thread(get_queue_status_sync)
                print(json.dumps(rows, indent=2, default=str))
        finally:
            await close_pool()

    asyncio.run(_run())


if __name__ == "__main__":
    main()
