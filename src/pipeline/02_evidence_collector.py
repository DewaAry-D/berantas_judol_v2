"""Modul 2: Pengumpul Bukti Pasif, XHR/Fetch JSON, QRIS, OSINT, dan Screenshot Terisolasi.

Usage:
    python -m src.pipeline.02_evidence_collector --seed contohjudol.com --tier FLAGSHIP
    python -m src.pipeline.02_evidence_collector --tier FACTORY --limit 10
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import html as html_lib
import json
import sys
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont
from playwright.async_api import Page, Response, async_playwright

from src.config import get_settings
from src.db import close_pool, get_sync_connection, upsert_pipeline_run
from src.utils.deep_validator import validate_deep_finding
from src.utils.http_client import build_async_client, detect_block_or_captcha, safe_probe_range
from src.utils.osint_tools import run_curl_head, run_dns_lookup, run_whois_lookup
from src.utils.qris_decoder import decode_qris_image
from src.utils.redactor import redact_text
from src.utils.time_utils import get_clock_context, now_wib_iso
from src.utils.urlscan_client import UrlscanClient


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _prepend_metadata_banner(
    img_path: Path,
    url: str,
    captured_at_wib: str,
    quality: int = 82,
) -> None:
    """Prepend a 34px metadata strip ABOVE the screenshot without obscuring any page pixels."""
    banner_h = 34
    with Image.open(img_path) as src:
        src_rgb = src.convert("RGB")
        w, h = src_rgb.size
        canvas = Image.new("RGB", (w, h + banner_h), color=(15, 23, 42))
        canvas.paste(src_rgb, (0, banner_h))
        draw = ImageDraw.Draw(canvas)
        font = ImageFont.load_default()
        label = f"URL: {url[:110]}  |  Waktu: {captured_at_wib}"
        draw.text((10, 10), label, fill=(248, 250, 252), font=font)
        canvas.save(img_path, format="JPEG", quality=quality)


async def _capture_qris_from_page(page: Page) -> list[dict[str, Any]]:
    """Inspect candidate QR/QRIS <img> and <canvas> elements and decode via OpenCV."""
    results: list[dict[str, Any]] = []
    try:
        candidates = page.locator(
            "img[src*='qr' i], img[alt*='qr' i], img[class*='qr' i], "
            "canvas[id*='qr' i], canvas[class*='qr' i], img[src^='data:image']"
        )
        count = min(await candidates.count(), 5)
        for idx in range(count):
            el = candidates.nth(idx)
            if not await el.is_visible():
                continue
            png_bytes = await el.screenshot(type="png")
            decoded = decode_qris_image(png_bytes)
            if decoded and decoded.get("nmid"):
                results.append(decoded)
    except Exception:
        pass
    return results


async def _render_redacted_deep_screenshot(
    page: Page,
    exposures: dict[str, Any],
    out_jpg: Path,
    jpeg_quality: int,
) -> bool:
    """Render a local HTML preview of ALREADY-REDACTED DEEP_* findings into ss_05_deep.jpg."""
    if not exposures:
        return False

    blocks: list[str] = []
    for code, info in exposures.items():
        url = html_lib.escape(str(info.get("url", "")))
        status = html_lib.escape(str(info.get("status_code", "")))
        sha = html_lib.escape(str(info.get("response_sha256", "")))
        raw_excerpt = str(info.get("redacted_excerpt", ""))
        safe_excerpt, _ = redact_text(raw_excerpt, redact_pii=True)
        blocks.append(
            f"<div class='card'><h3>{html_lib.escape(code)} (HTTP {status})</h3>"
            f"<div class='meta'>URL: {url} | SHA-256: {sha}</div>"
            f"<pre>{html_lib.escape(safe_excerpt)}</pre></div>"
        )

    preview_html = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><style>"
        "body{font-family:Consolas,monospace;background:#0f172a;color:#e2e8f0;padding:24px;}"
        "h2{color:#38bdf8;margin-bottom:4px;} .sub{color:#94a3b8;font-size:12px;margin-bottom:16px;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:8px;padding:14px;margin-bottom:14px;}"
        ".meta{color:#fbbf24;font-size:12px;margin-bottom:8px;word-break:break-all;}"
        "pre{background:#020617;padding:12px;border-radius:6px;white-space:pre-wrap;color:#a7f3d0;}"
        "</style></head><body>"
        "<h2>Passive Exposure Preview (Redacted)</h2>"
        f"<div class='sub'>Generated: {html_lib.escape(now_wib_iso())} | Secrets masked as REDACTED_SHA256</div>"
        + "".join(blocks)
        + "</body></html>"
    )
    await page.set_content(preview_html)
    await page.screenshot(path=str(out_jpg), type="jpeg", quality=jpeg_quality)
    return True


async def collect_cluster_evidence(
    seed_domain: str,
    *,
    tier: str = "FACTORY",
    base_url: str | None = None,
    passive_exposures: dict[str, Any] | None = None,
    skip_osint: bool = False,
    skip_urlscan: bool = False,
) -> dict[str, Any]:
    """Collect screenshots, raw HTTP, rendered DOM, XHR JSON, QRIS, and OSINT for `seed_domain`."""
    settings = get_settings()
    target_base = (base_url or f"https://{seed_domain}").rstrip("/")
    raw_dir = settings.evidence_dir / seed_domain / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)

    clock = get_clock_context()
    endpoints = [
        ("home", f"{target_base}/", "ss_01_home.jpg"),
        ("linkalt", f"{target_base}/link-alternatif", "ss_02_linkalt.jpg"),
        ("deposit", f"{target_base}/deposit", "ss_03_deposit.jpg"),
        ("terms", f"{target_base}/terms", None),
    ]

    raw_http_records: dict[str, Any] = {}
    rendered_doms: dict[str, str] = {}
    xhr_json: list[dict[str, Any]] = []
    qris_results: list[dict[str, Any]] = []
    screenshots_meta: dict[str, Any] = {}

    # 1. Raw HTTP capture via hardened httpx client
    async with build_async_client() as client:
        for key, url, _ in endpoints:
            probe = await safe_probe_range(client, url, max_bytes=settings.MAX_HTML_BYTES)
            red_text, rtags = redact_text(probe.text_preview, redact_pii=False)
            raw_http_records[key] = {
                "url": url,
                "final_url": probe.final_url,
                "status_code": probe.status_code,
                "content_type": probe.content_type,
                "response_sha256": probe.response_sha256,
                "block_reason": probe.block_reason,
                "redaction_tags": rtags,
                "text": red_text[:120000],
            }

        # Sesuai CONTEXT.md: item DEEP_* dihapus & tidak diterima situs; tidak melakukan probe path sensitif.
        exposures: dict[str, Any] = {}

    # 2. Playwright browser collection (XHR intercept, rendered DOM, QRIS, isolated screenshots)
    proxy_cfg = None
    proxy_url = settings.HTTPS_PROXY or settings.HTTP_PROXY
    if proxy_url:
        proxy_cfg = {"server": proxy_url}

    async with async_playwright() as p:
        is_flagship = tier.upper() == "FLAGSHIP"
        if is_flagship:
            profile_dir = settings.flagship_profile_path
            profile_dir.mkdir(parents=True, exist_ok=True)
            context = await p.chromium.launch_persistent_context(
                user_data_dir=str(profile_dir),
                headless=False,
                viewport={"width": 1366, "height": 860},
                user_agent=settings.DEFAULT_USER_AGENT,
                ignore_https_errors=True,
                proxy=proxy_cfg,
            )
            browser = None
            page = context.pages[0] if context.pages else await context.new_page()
        else:
            browser = await p.chromium.launch(headless=True, proxy=proxy_cfg)
            context = await browser.new_context(
                viewport={"width": 1440, "height": 900},
                user_agent=settings.DEFAULT_USER_AGENT,
                ignore_https_errors=True,
            )
            page = await context.new_page()

        async def _on_response(resp: Response) -> None:
            try:
                ctype = (resp.headers.get("content-type") or "").lower()
                rtype = resp.request.resource_type
                if "json" in ctype or rtype in ("xhr", "fetch"):
                    if len(xhr_json) >= 40:
                        return
                    body_txt = await resp.text()
                    red_body, _ = redact_text(body_txt[:16384], redact_pii=False)
                    parsed: Any
                    try:
                        parsed = json.loads(red_body)
                    except Exception:
                        parsed = red_body[:4000]
                    xhr_json.append(
                        {
                            "url": resp.url,
                            "status": resp.status,
                            "content_type": ctype,
                            "data": parsed,
                        }
                    )
            except Exception:
                pass

        page.on("response", _on_response)

        try:
            for key, url, ss_name in endpoints:
                try:
                    resp = await page.goto(url, wait_until="domcontentloaded", timeout=20000)
                    await page.wait_for_timeout(1200)
                    status = resp.status if resp else 0
                    title = await page.title()
                    dom_html = await page.content()
                    final_url = page.url
                except Exception as exc:
                    screenshots_meta[key] = {"url": url, "status": "NAV_ERROR", "error": str(exc)}
                    continue

                red_dom, _ = redact_text(dom_html[:150000], redact_pii=False)
                rendered_doms[key] = red_dom

                block_reason = detect_block_or_captcha(status, title, dom_html, final_url)
                if block_reason:
                    screenshots_meta[key] = {
                        "url": final_url,
                        "status": "BLOCKED_OR_CAPTCHA",
                        "reason": block_reason,
                        "captured_at_wib": now_wib_iso(),
                    }
                    continue

                if key in ("home", "deposit"):
                    qris_found = await _capture_qris_from_page(page)
                    qris_results.extend(qris_found)

                if ss_name and status in (200, 206):
                    ss_path = raw_dir / ss_name
                    captured_wib = now_wib_iso()
                    await page.screenshot(
                        path=str(ss_path),
                        type="jpeg",
                        quality=settings.SCREENSHOT_JPEG_QUALITY,
                    )
                    if settings.SCREENSHOT_STRIP_BANNER:
                        _prepend_metadata_banner(
                            ss_path,
                            final_url,
                            captured_wib,
                            quality=settings.SCREENSHOT_JPEG_QUALITY,
                        )
                    screenshots_meta[key] = {
                        "file": ss_name,
                        "url": final_url,
                        "http_status": status,
                        "title": title[:140],
                        "sha256": _sha256_file(ss_path),
                        "captured_at_wib": captured_wib,
                        "banner_embedded": settings.SCREENSHOT_STRIP_BANNER,
                        "mode": "FLAGSHIP_ISOLATED" if is_flagship else "FACTORY_HEADLESS",
                    }

            # ss_05_deep.jpg dinonaktifkan sesuai CONTEXT.md (item DEEP_* dihapus)
        finally:
            await context.close()
            if browser is not None:
                await browser.close()

    # 3. OSINT tools & urlscan.io
    osint_data: dict[str, Any] = {}
    urlscan_data: dict[str, Any] = {"status": "SKIPPED"}
    if not skip_osint:
        curl_res, dns_res, whois_res = await asyncio.gather(
            run_curl_head(f"{target_base}/"),
            run_dns_lookup(seed_domain),
            run_whois_lookup(seed_domain),
        )
        osint_data = {"curl": curl_res, "dns": dns_res, "whois": whois_res}
    if not skip_urlscan:
        urlscan_data = await UrlscanClient().scan_and_poll(seed_domain)

    # 4. Write redacted http_osint_dump.json & meta.json
    dump_payload = {
        "seed_domain": seed_domain,
        "tier": tier.upper(),
        "clock": clock,
        "vantage_point": settings.VANTAGE_POINT_LABEL,
        "user_agent": settings.DEFAULT_USER_AGENT,
        "raw_http": raw_http_records,
        "rendered_dom": rendered_doms,
        "xhr_json": xhr_json,
        "qris_results": qris_results,
        "passive_exposures": exposures,
        "osint": osint_data,
        "urlscan": urlscan_data,
    }
    dump_path = raw_dir / "http_osint_dump.json"
    dump_path.write_text(json.dumps(dump_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    meta_payload = {
        "seed_domain": seed_domain,
        "tier": tier.upper(),
        "clock": clock,
        "vantage_point": settings.VANTAGE_POINT_LABEL,
        "dump_sha256": _sha256_file(dump_path),
        "screenshots": screenshots_meta,
    }
    meta_path = raw_dir / "meta.json"
    meta_path.write_text(json.dumps(meta_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta_payload


def _load_target_clusters_sync(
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
                    "SELECT id, seed_domain, tier, passive_exposures FROM h303_clusters WHERE seed_domain = %s;",
                    (seed,),
                )
                rows = list(cur.fetchall())
                if not rows:
                    return [{"id": None, "seed_domain": seed, "tier": tier or "FACTORY", "passive_exposures": {}}]
                return rows

            query = """
                SELECT c.id, c.seed_domain, c.tier, c.passive_exposures
                FROM h303_clusters c
                LEFT JOIN h303_pipeline_runs r
                  ON r.seed_domain = c.seed_domain AND r.stage = 'COLLECT'
                WHERE (%s::text IS NULL OR c.tier = %s)
                  AND (%s IS TRUE OR r.status IS DISTINCT FROM 'DONE')
                ORDER BY CASE WHEN c.tier = 'FLAGSHIP' THEN 0 ELSE 1 END, c.estimated_score DESC
                LIMIT %s;
            """
            cur.execute(query, (tier, tier, force, limit))
            return list(cur.fetchall())


def _mark_cluster_collected_sync(cluster_id: int) -> None:
    with get_sync_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE h303_clusters SET status = 'COLLECTED', updated_at = NOW() WHERE id = %s;",
                (cluster_id,),
            )
        conn.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Hackathon 303 Evidence & Screenshot Collector")
    parser.add_argument("--seed", type=str, default=None, help="Seed domain spesifik")
    parser.add_argument("--tier", type=str, default=None, choices=["FLAGSHIP", "FACTORY"], help="Filter tier")
    parser.add_argument("--limit", type=int, default=10, help="Jumlah klaster per batch")
    parser.add_argument("--force", action="store_true", help="Kumpulkan ulang meski stage COLLECT sudah DONE")
    parser.add_argument("--skip-urlscan", action="store_true", help="Lewati panggilan urlscan.io")
    args = parser.parse_args()

    async def _run() -> None:
        try:
            print(f"[COLLECT] Memuat target (seed={args.seed}, tier={args.tier}, limit={args.limit})...", file=sys.stderr, flush=True)
            targets = await asyncio.to_thread(
                _load_target_clusters_sync,
                seed=args.seed,
                tier=args.tier,
                limit=args.limit,
                force=args.force,
            )
            if not targets:
                print(
                    f"[COLLECT] Tidak ada klaster ditemukan (tier={args.tier}). Jalankan 01_cluster_miner.py terlebih dahulu tanpa --dry-run.",
                    file=sys.stderr,
                    flush=True,
                )
            results = []
            for idx, t in enumerate(targets, start=1):
                sd = t["seed_domain"]
                cid = t.get("id")
                t_tier = args.tier or t.get("tier") or "FACTORY"
                print(f"[COLLECT] ({idx}/{len(targets)}) Mengumpulkan bukti: {sd} (tier={t_tier})...", file=sys.stderr, flush=True)
                await upsert_pipeline_run(sd, "COLLECT", "RUNNING", cluster_id=cid)
                try:
                    meta = await collect_cluster_evidence(
                        sd,
                        tier=t_tier,
                        passive_exposures=t.get("passive_exposures") or {},
                        skip_urlscan=args.skip_urlscan,
                    )
                    if cid:
                        await asyncio.to_thread(_mark_cluster_collected_sync, cid)
                    await upsert_pipeline_run(sd, "COLLECT", "DONE", cluster_id=cid)
                    print(f"[COLLECT] ({idx}/{len(targets)}) Selesai: {sd} | SS={list(meta['screenshots'].keys())}", file=sys.stderr, flush=True)
                    results.append({"seed_domain": sd, "status": "DONE", "screenshots": list(meta["screenshots"].keys())})
                except Exception as exc:
                    await upsert_pipeline_run(sd, "COLLECT", "FAILED", cluster_id=cid, error_message=str(exc))
                    print(f"[COLLECT] ({idx}/{len(targets)}) GAGAL: {sd} | {exc}", file=sys.stderr, flush=True)
                    results.append({"seed_domain": sd, "status": "FAILED", "error": str(exc)})
            print(json.dumps(results, indent=2))
        finally:
            await close_pool()

    asyncio.run(_run())


if __name__ == "__main__":
    main()
