"""Modul 4: Generator PDF 10 Halaman Tetap, PDF Validator, dan Sinkronisasi Private R2.

Usage:
    python -m src.pipeline.04_build_dossier --seed contohjudol.com
    python -m src.pipeline.04_build_dossier --tier FLAGSHIP --limit 4
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import sys
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from playwright.async_api import async_playwright

from src.config import TEMPLATES_DIR, get_settings
from src.db import close_pool, get_sync_connection, upsert_pipeline_run
from src.models.claims import ClaimsDetailDocument, ClaimsDocument
from src.utils.pdf_validator import validate_dossier_pdf
from src.utils.r2_storage import upload_cluster_artifacts
from src.utils.redactor import redact_text
from src.utils.time_utils import get_clock_context, now_wib_iso


def _encode_b64_if_exists(path: Path) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    return base64.b64encode(path.read_bytes()).decode("ascii")


def _safe_truncate(text: str, limit: int) -> str:
    red, _ = redact_text(text or "", redact_pii=True)
    if len(red) <= limit:
        return red
    return red[:limit] + "\n... [TRUNCATED UNTUK MENJAGA LAYOUT 10 HALAMAN]"


def _has_real_r2_creds() -> bool:
    s = get_settings()
    return bool(
        s.R2_ACCOUNT_ID
        and "your_cloudflare" not in s.R2_ACCOUNT_ID
        and s.R2_ACCESS_KEY_ID
        and "your_r2" not in s.R2_ACCESS_KEY_ID
        and s.R2_SECRET_ACCESS_KEY
        and "your_r2" not in s.R2_SECRET_ACCESS_KEY
    )


async def build_dossier(
    seed_domain: str,
    *,
    cluster_domain_rows: list[dict[str, Any]] | None = None,
    cluster_unique_signals: list[str] | None = None,
    skip_r2: bool = False,
) -> dict[str, Any]:
    """Render 10-page dossier.pdf, run pdf_validator, and optionally upload to Private R2."""
    settings = get_settings()
    seed_dir = settings.evidence_dir / seed_domain
    raw_dir = seed_dir / "raw"
    detail_path = seed_dir / "claims_detail.json"
    claims_path = seed_dir / "claims.json"
    if not detail_path.exists() and not claims_path.exists():
        raise FileNotFoundError(f"claims_detail.json / claims.json tidak ditemukan untuk {seed_domain}")

    if detail_path.exists():
        claims_doc = ClaimsDetailDocument.model_validate_json(detail_path.read_text(encoding="utf-8"))
        if claims_path.exists():
            portal_doc = ClaimsDocument.model_validate_json(claims_path.read_text(encoding="utf-8"))
        else:
            portal_doc = claims_doc.to_portal_claims(
                team=settings.TEAM_NAME,
                contact=settings.TEAM_CONTACT_EMAIL,
            )
            claims_path.write_text(portal_doc.model_dump_json(indent=2, exclude_none=True), encoding="utf-8")
    else:
        claims_doc = ClaimsDetailDocument.model_validate_json(claims_path.read_text(encoding="utf-8"))
        portal_doc = claims_doc.to_portal_claims(
            team=settings.TEAM_NAME,
            contact=settings.TEAM_CONTACT_EMAIL,
        )
    analysis = (
        json.loads((seed_dir / "analysis.json").read_text(encoding="utf-8"))
        if (seed_dir / "analysis.json").exists()
        else {}
    )
    dump = (
        json.loads((raw_dir / "http_osint_dump.json").read_text(encoding="utf-8"))
        if (raw_dir / "http_osint_dump.json").exists()
        else {}
    )
    meta = (
        json.loads((raw_dir / "meta.json").read_text(encoding="utf-8"))
        if (raw_dir / "meta.json").exists()
        else {}
    )

    items_by_page: dict[int, list[Any]] = {p: [] for p in range(1, 11)}
    active_items = [it for it in claims_doc.items if it.enabled]
    for it in active_items:
        items_by_page[it.evidence_page].append(it)

    screenshots = {
        "home_b64": _encode_b64_if_exists(raw_dir / "ss_01_home.jpg"),
        "linkalt_b64": _encode_b64_if_exists(raw_dir / "ss_02_linkalt.jpg"),
        "deposit_b64": _encode_b64_if_exists(raw_dir / "ss_03_deposit.jpg"),
        "deep_b64": _encode_b64_if_exists(raw_dir / "ss_05_deep.jpg"),
        "ticket_b64": _encode_b64_if_exists(raw_dir / "ss_06_ticket.jpg"),
    }

    raw_osint = dump.get("osint") or {}
    osint = {
        "curl": raw_osint.get("curl") or {},
        "dns": raw_osint.get("dns") or {},
        "whois": raw_osint.get("whois") or {},
    }
    raw_ss_meta = meta.get("screenshots") or {}
    ss_meta = {
        "home": raw_ss_meta.get("home") or {},
        "linkalt": raw_ss_meta.get("linkalt") or {},
        "deposit": raw_ss_meta.get("deposit") or {},
        "deep": raw_ss_meta.get("deep") or {},
        "ticket": raw_ss_meta.get("ticket") or {},
    }
    dns_curl_txt = (
        f"--- CURL ---\n{(osint.get('curl') or {}).get('raw_output', 'N/A')}\n\n"
        f"--- DNS ---\n{(osint.get('dns') or {}).get('raw_output', 'N/A')}"
    )
    whois_txt = (osint.get("whois") or {}).get("raw_output", "N/A")
    pay_qris_txt = json.dumps(
        {"qris_results": dump.get("qris_results", []), "xhr_count": len(dump.get("xhr_json", []))},
        ensure_ascii=False,
        indent=2,
    )

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html"]),
    )
    template = env.get_template("dossier.html")
    css_content = (TEMPLATES_DIR / "dossier.css").read_text(encoding="utf-8")

    html_out = template.render(
        css_content=css_content,
        claims=claims_doc,
        portal_claims=portal_doc,
        team_name=portal_doc.team,
        team_contact=portal_doc.contact,
        today_date=now_wib_iso()[:10],
        tier=dump.get("tier", "FACTORY"),
        clock=dump.get("clock") or get_clock_context(),
        executive_summary=_safe_truncate(
            analysis.get("executive_summary") or f"Klaster {seed_domain}", 800
        ),
        active_items=active_items,
        items_by_page=items_by_page,
        claims_json_preview=portal_doc.model_dump_json(indent=2, exclude_none=True),
        screenshots=screenshots,
        ss_meta=ss_meta,
        cluster_domain_rows=cluster_domain_rows or [],
        cluster_unique_signals=cluster_unique_signals or [],
        osint=osint,
        urlscan=dump.get("urlscan") or {},
        osint_dns_curl_preview=_safe_truncate(dns_curl_txt, 1400),
        osint_whois_preview=_safe_truncate(whois_txt, 1600),
        payment_qris_preview=_safe_truncate(pay_qris_txt, 1000),
    )

    pdf_path = seed_dir / "dossier.pdf"
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        page = await browser.new_page()
        await page.set_content(html_out, wait_until="load")
        await page.pdf(
            path=str(pdf_path),
            format="A4",
            print_background=True,
            display_header_footer=True,
            header_template="<div></div>",
            footer_template=(
                "<div style='font-size:8px;width:100%;text-align:right;padding-right:12mm;color:#64748b;'>"
                "Hackathon 303 Dossier | Hal. <span class='pageNumber'></span> / <span class='totalPages'></span>"
                "</div>"
            ),
        )
        await browser.close()

    validation = validate_dossier_pdf(pdf_path, claims_doc, require_full_page2_json=True)
    if not validation.valid:
        raise RuntimeError(
            f"PDF Validator menolak {pdf_path.name}: {'; '.join(validation.errors)}"
        )

    r2_info: dict[str, Any] = {"uploaded": False}
    if not skip_r2 and _has_real_r2_creds():
        r2_res = await asyncio.to_thread(upload_cluster_artifacts, seed_domain, seed_dir)
        r2_info = {"uploaded": True, **r2_res}

    return {
        "seed_domain": seed_domain,
        "pdf_path": str(pdf_path),
        "page_count": validation.page_count,
        "size_bytes": validation.size_bytes,
        "warnings": validation.warnings,
        "r2": r2_info,
    }


def _load_build_targets_sync(*, seed: str | None, tier: str | None, limit: int) -> list[dict[str, Any]]:
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            if seed:
                cur.execute("SELECT id, seed_domain, unique_signals FROM h303_clusters WHERE seed_domain = %s;", (seed,))
                row = cur.fetchone()
                if not row:
                    return [{"id": None, "seed_domain": seed, "domain_rows": [], "unique_signals": []}]
                cur.execute(
                    "SELECT domain, favicon_mmh3, tracker_ids, san_domains, payment_fingerprints, ns_records, ip_address "
                    "FROM h303_cluster_domains WHERE cluster_id = %s ORDER BY domain;",
                    (row["id"],),
                )
                return [{"id": row["id"], "seed_domain": seed, "domain_rows": list(cur.fetchall()), "unique_signals": row.get("unique_signals") or []}]

            cur.execute(
                """
                SELECT c.id, c.seed_domain, c.unique_signals
                FROM h303_clusters c
                WHERE c.status IN ('ANALYZED', 'BUILT', 'READY_QA')
                  AND (%s::text IS NULL OR c.tier = %s)
                ORDER BY CASE WHEN c.tier = 'FLAGSHIP' THEN 0 ELSE 1 END, c.estimated_score DESC
                LIMIT %s;
                """,
                (tier, tier, limit),
            )
            out = []
            for r in cur.fetchall():
                cur.execute(
                    "SELECT domain, favicon_mmh3, tracker_ids, san_domains, payment_fingerprints, ns_records, ip_address "
                    "FROM h303_cluster_domains WHERE cluster_id = %s ORDER BY domain;",
                    (r["id"],),
                )
                out.append({
                    "id": r["id"],
                    "seed_domain": r["seed_domain"],
                    "domain_rows": list(cur.fetchall()),
                    "unique_signals": r.get("unique_signals") or [],
                })
            return out


def _update_build_db_sync(cluster_id: int, r2_info: dict[str, Any]) -> None:
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE h303_clusters SET status = 'BUILT', updated_at = NOW() WHERE id = %s;", (cluster_id,))
            cur.execute(
                """
                UPDATE h303_submissions
                SET r2_pdf_key = COALESCE(%s, r2_pdf_key),
                    r2_raw_prefix = COALESCE(%s, r2_raw_prefix),
                    status = CASE WHEN status = 'SUBMITTED' THEN 'SUBMITTED' ELSE 'READY_QA' END,
                    updated_at = NOW()
                WHERE cluster_id = %s;
                """,
                (r2_info.get("r2_pdf_key"), r2_info.get("r2_raw_prefix"), cluster_id),
            )
        conn.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Hackathon 303 10-Page Dossier PDF Builder")
    parser.add_argument("--seed", type=str, default=None, help="Seed domain spesifik")
    parser.add_argument("--tier", type=str, default=None, choices=["FLAGSHIP", "FACTORY"], help="Filter tier")
    parser.add_argument("--limit", type=int, default=10, help="Jumlah klaster per batch")
    parser.add_argument("--skip-r2", action="store_true", help="Lewati upload ke Cloudflare R2")
    args = parser.parse_args()

    async def _run() -> None:
        try:
            print(f"[BUILD] Memuat target (seed={args.seed}, tier={args.tier}, limit={args.limit})...", file=sys.stderr, flush=True)
            targets = await asyncio.to_thread(
                _load_build_targets_sync, seed=args.seed, tier=args.tier, limit=args.limit
            )
            if not targets:
                print(
                    f"[BUILD] Tidak ada klaster berstatus ANALYZED/BUILT/READY_QA (tier={args.tier}). "
                    "Pastikan 03_deepseek_analyzer sudah berhasil dijalankan.",
                    file=sys.stderr,
                    flush=True,
                )
            results = []
            for idx, t in enumerate(targets, start=1):
                sd = t["seed_domain"]
                cid = t.get("id")
                print(f"[BUILD] ({idx}/{len(targets)}) Merender dossier.pdf 10 halaman: {sd}...", file=sys.stderr, flush=True)
                await upsert_pipeline_run(sd, "BUILD", "RUNNING", cluster_id=cid)
                try:
                    res = await build_dossier(
                        sd,
                        cluster_domain_rows=t.get("domain_rows"),
                        cluster_unique_signals=t.get("unique_signals"),
                        skip_r2=args.skip_r2,
                    )
                    if cid:
                        await asyncio.to_thread(_update_build_db_sync, cid, res["r2"])
                    await upsert_pipeline_run(sd, "BUILD", "DONE", cluster_id=cid)
                    print(
                        f"[BUILD] ({idx}/{len(targets)}) Selesai: {sd} | pages={res['page_count']} size={res['size_bytes']}B r2={res['r2'].get('uploaded')}",
                        file=sys.stderr,
                        flush=True,
                    )
                    results.append(res)
                except Exception as exc:
                    await upsert_pipeline_run(sd, "BUILD", "FAILED", cluster_id=cid, error_message=str(exc))
                    print(f"[BUILD] ({idx}/{len(targets)}) GAGAL: {sd} | {exc}", file=sys.stderr, flush=True)
                    results.append({"seed_domain": sd, "status": "FAILED", "error": str(exc)})
            print(json.dumps(results, indent=2))
        finally:
            await close_pool()

    asyncio.run(_run())


if __name__ == "__main__":
    main()
