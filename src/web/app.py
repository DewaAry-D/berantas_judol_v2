"""FastAPI Localhost QA, Rebuild, Download ZIP, and Submission Guard UI.

Run:
    uvicorn src.web.app:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import asyncio
import importlib
import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from src.config import ROOT_DIR, get_settings, load_item_catalog, load_scoring_rules
from src.db import get_sync_connection
from src.models.claims import ClaimItem, ClaimsDetailDocument, ClaimsDocument
from src.utils.time_utils import now_utc

builder = importlib.import_module("src.pipeline.04_build_dossier")
submit_mgr = importlib.import_module("src.pipeline.05_submit_manager")
verifier = importlib.import_module("src.pipeline.06_independent_verifier")

WEB_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(WEB_TEMPLATES_DIR))

app = FastAPI(title="Hackathon 303 Localhost QA")
_rebuild_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)


def _use_db() -> bool:
    s = get_settings()
    return bool(s.DATABASE_URL and "ep-your-project" not in s.DATABASE_URL and "USER:PASSWORD" not in s.DATABASE_URL)


def _qa_state_path(seed_domain: str) -> Path:
    return get_settings().evidence_dir / seed_domain / "qa_state.json"


def _read_local_state(seed_domain: str) -> dict[str, Any]:
    p = _qa_state_path(seed_domain)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {
        "seed_domain": seed_domain,
        "tier": "FACTORY",
        "status": "DRAFT",
        "human_qa_passed": False,
        "human_qa_notes": "",
        "update_count": 0,
        "max_updates": get_settings().MAX_UPDATES_PER_SUBMISSION,
        "portal_submission_id": None,
        "submitted_at": None,
        "ticket_refs": [],
    }


def _write_local_state(seed_domain: str, state: dict[str, Any]) -> None:
    p = _qa_state_path(seed_domain)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, ensure_ascii=False, indent=2, default=str), encoding="utf-8")


def _get_global_last_submitted_sync() -> datetime | None:
    if _use_db():
        try:
            with get_sync_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT MAX(submitted_at) AS last_sub FROM h303_submissions;")
                    row = cur.fetchone()
                    if row and row["last_sub"]:
                        return row["last_sub"]
        except Exception:
            pass
    ev_dir = get_settings().evidence_dir
    if not ev_dir.exists():
        return None
    latest: datetime | None = None
    for state_file in ev_dir.glob("*/qa_state.json"):
        try:
            st = json.loads(state_file.read_text(encoding="utf-8"))
            if st.get("submitted_at"):
                dt = datetime.fromisoformat(st["submitted_at"])
                if latest is None or dt > latest:
                    latest = dt
        except Exception:
            pass
    return latest


def _list_clusters_sync() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if _use_db():
        try:
            with get_sync_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT c.seed_domain, c.tier, c.domain_count, c.estimated_score, c.status,
                               COALESCE(s.human_qa_passed, FALSE) AS human_qa_passed,
                               COALESCE(s.update_count, 0) AS update_count,
                               COALESCE(s.max_updates, 5) AS max_updates,
                               s.status AS sub_status,
                               s.submitted_at
                        FROM h303_clusters c
                        LEFT JOIN h303_submissions s ON s.cluster_id = c.id
                        ORDER BY CASE WHEN c.tier = 'FLAGSHIP' THEN 0 ELSE 1 END,
                                 c.estimated_score DESC, c.seed_domain ASC;
                        """
                    )
                    rows = list(cur.fetchall())
        except Exception:
            rows = []

    if not rows:
        ev_dir = get_settings().evidence_dir
        if ev_dir.exists():
            for d in sorted(ev_dir.iterdir()):
                if not d.is_dir() or d.name.startswith("."):
                    continue
                detail_p = d / "claims_detail.json"
                claims_p = detail_p if detail_p.exists() else (d / "claims.json")
                if not claims_p.exists():
                    continue
                claims = json.loads(claims_p.read_text(encoding="utf-8"))
                st = _read_local_state(d.name)
                rows.append(
                    {
                        "seed_domain": d.name,
                        "tier": st.get("tier", "FACTORY"),
                        "domain_count": len(claims.get("cluster_domains", claims.get("cluster_claim", []))),
                        "estimated_score": claims.get("estimated_points_capped", 0),
                        "status": st.get("status", "READY_QA"),
                        "human_qa_passed": bool(st.get("human_qa_passed", False)),
                        "update_count": int(st.get("update_count", 0)),
                        "max_updates": int(st.get("max_updates", 5)),
                        "sub_status": st.get("status", "DRAFT"),
                        "submitted_at": st.get("submitted_at"),
                    }
                )
    return rows


def _get_submission_record_sync(seed_domain: str) -> dict[str, Any]:
    if _use_db():
        try:
            with get_sync_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT * FROM h303_submissions WHERE seed_domain = %s;",
                        (seed_domain,),
                    )
                    row = cur.fetchone()
                    if row:
                        return dict(row)
        except Exception:
            pass
    return _read_local_state(seed_domain)


def _save_qa_state_sync(
    seed_domain: str,
    human_qa_passed: bool,
    human_qa_notes: str,
    portal_doc: ClaimsDocument,
) -> None:
    st = _read_local_state(seed_domain)
    st["human_qa_passed"] = human_qa_passed
    st["human_qa_notes"] = human_qa_notes
    _write_local_state(seed_domain, st)

    if _use_db():
        try:
            with get_sync_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE h303_submissions
                        SET human_qa_passed = %s,
                            human_qa_notes = %s,
                            claims_json = %s::jsonb,
                            updated_at = NOW()
                        WHERE seed_domain = %s;
                        """,
                        (human_qa_passed, human_qa_notes, portal_doc.model_dump_json(exclude_none=True), seed_domain),
                    )
                conn.commit()
        except Exception:
            pass


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request) -> HTMLResponse:
    clusters = await asyncio.to_thread(_list_clusters_sync)
    last_sub = await asyncio.to_thread(_get_global_last_submitted_sync)
    _, cooldown_rem = submit_mgr.check_submit_cooldown(
        last_sub, get_settings().SUBMIT_COOLDOWN_SECONDS
    )
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "clusters": clusters,
            "cooldown_remaining": cooldown_rem,
        },
    )


@app.get("/clusters/{seed}", response_class=HTMLResponse)
async def cluster_detail(request: Request, seed: str) -> HTMLResponse:
    settings = get_settings()
    seed_dir = settings.evidence_dir / seed
    detail_path = seed_dir / "claims_detail.json"
    claims_path = detail_path if detail_path.exists() else (seed_dir / "claims.json")
    if not claims_path.exists():
        raise HTTPException(status_code=404, detail=f"Klaster {seed} belum dianalisis (claims_detail.json tidak ada).")

    claims = ClaimsDetailDocument.model_validate_json(claims_path.read_text(encoding="utf-8"))
    sub_rec = await asyncio.to_thread(_get_submission_record_sync, seed)
    abuse_draft = (
        (seed_dir / "abuse_draft.txt").read_text(encoding="utf-8")
        if (seed_dir / "abuse_draft.txt").exists()
        else ""
    )
    raw_dir = seed_dir / "raw"
    ss_files = [
        f
        for f in (
            "ss_01_home.jpg",
            "ss_02_linkalt.jpg",
            "ss_03_deposit.jpg",
            "ss_05_deep.jpg",
            "ss_06_ticket.jpg",
        )
        if (raw_dir / f).exists()
    ]
    return templates.TemplateResponse(
        request,
        "detail.html",
        {
            "seed": seed,
            "claims": claims,
            "sub": sub_rec,
            "abuse_draft": abuse_draft,
            "ss_files": ss_files,
            "pdf_exists": (seed_dir / "dossier.pdf").exists(),
        },
    )


@app.get("/evidence/{seed}/raw/{filename}")
async def serve_raw_image(seed: str, filename: str) -> FileResponse:
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(status_code=400, detail="Nama file tidak valid.")
    target = get_settings().evidence_dir / seed / "raw" / filename
    if not target.exists():
        raise HTTPException(status_code=404, detail="Gambar tidak ditemukan.")
    return FileResponse(target)


@app.post("/clusters/{seed}/qa")
async def save_qa(
    seed: str,
    human_qa_passed: bool = Form(False),
    human_qa_notes: str = Form(""),
    ticket_item_code: str = Form("ACT_TICKET"),
    ticket_ref_id: str = Form(""),
    enabled_codes: list[str] = Form(default=[]),
    ticket_image: UploadFile | None = File(default=None),
) -> RedirectResponse:
    settings = get_settings()
    seed_dir = settings.evidence_dir / seed
    detail_path = seed_dir / "claims_detail.json"
    portal_path = seed_dir / "claims.json"
    src_path = detail_path if detail_path.exists() else portal_path
    if not src_path.exists():
        raise HTTPException(status_code=404, detail="claims_detail.json tidak ditemukan.")

    if ticket_image and ticket_image.filename:
        raw_dir = seed_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        content = await ticket_image.read()
        if content:
            (raw_dir / "ss_06_ticket.jpg").write_bytes(content)

    claims = ClaimsDetailDocument.model_validate_json(src_path.read_text(encoding="utf-8"))
    enabled_set = set(enabled_codes)

    updated_items: list[ClaimItem] = []
    has_ticket_code = False
    for it in claims.items:
        new_enabled = it.item_code in enabled_set if enabled_codes else it.enabled
        new_ref = it.ref_id
        if it.item_code == ticket_item_code and ticket_ref_id.strip():
            new_ref = ticket_ref_id.strip()
            new_enabled = True
            has_ticket_code = True
        updated_items.append(
            ClaimItem(**{**it.model_dump(), "enabled": new_enabled, "ref_id": new_ref})
        )

    if ticket_ref_id.strip() and not has_ticket_code:
        catalog = load_item_catalog()
        if ticket_item_code in catalog:
            spec = catalog[ticket_item_code]
            updated_items.append(
                ClaimItem(
                    item_code=ticket_item_code,
                    claim_class=spec["claim_class"],
                    points=spec["points"],
                    enabled=True,
                    evidence_page=spec["default_evidence_page"],
                    evidence_excerpt=f"Tiket laporan abuse {ticket_item_code} ref {ticket_ref_id.strip()}.",
                    source_url=f"https://{seed}/",
                    repro_command=f"manual-ticket:{ticket_ref_id.strip()}",
                    response_sha256="manual",
                    verified_by_gate=True,
                    ref_id=ticket_ref_id.strip(),
                )
            )

    cap = int(load_scoring_rules()["cluster_cap_points"])
    raw_sum = sum(i.points for i in updated_items if i.enabled)
    new_detail = ClaimsDetailDocument(
        **{
            **claims.model_dump(),
            "items": [i.model_dump() for i in updated_items],
            "estimated_points_raw": raw_sum,
            "estimated_points_capped": min(cap, raw_sum),
        }
    )
    new_portal = new_detail.to_portal_claims(
        team=settings.TEAM_NAME,
        contact=settings.TEAM_CONTACT_EMAIL,
    )
    detail_path.write_text(new_detail.model_dump_json(indent=2), encoding="utf-8")
    portal_path.write_text(new_portal.model_dump_json(indent=2, exclude_none=True), encoding="utf-8")

    await asyncio.to_thread(_save_qa_state_sync, seed, human_qa_passed, human_qa_notes, new_portal)
    return RedirectResponse(url=f"/clusters/{seed}", status_code=303)


@app.post("/clusters/{seed}/reverify")
async def reverify_cluster(seed: str, skip_dns: bool = False) -> JSONResponse:
    try:
        res = await verifier.verify_cluster_independently(seed, skip_dns=skip_dns)
        return JSONResponse(res)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/clusters/{seed}/rebuild")
async def rebuild_cluster(seed: str, skip_r2: bool = False) -> JSONResponse:
    lock = _rebuild_locks[seed]
    async with lock:
        try:
            res = await builder.build_dossier(seed, skip_r2=skip_r2)
            return JSONResponse({"status": "OK", **res})
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/clusters/{seed}/download")
async def download_zip(seed: str, override: int = 0) -> FileResponse:
    sub_rec = await asyncio.to_thread(_get_submission_record_sync, seed)
    if not sub_rec.get("human_qa_passed") and override != 1:
        raise HTTPException(
            status_code=403,
            detail="Human Spot-Check (human_qa_passed) wajib dicentang sebelum Download ZIP.",
        )
    try:
        zip_path = await asyncio.to_thread(submit_mgr.package_submission_zip, seed)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return FileResponse(
        path=zip_path,
        filename=f"submission_{seed}.zip",
        media_type="application/zip",
    )


@app.post("/clusters/{seed}/mark-submitted")
async def mark_submitted(seed: str, portal_submission_id: str = Form("PORTAL-OK")) -> JSONResponse:
    settings = get_settings()
    last_sub = await asyncio.to_thread(_get_global_last_submitted_sync)
    eligible, rem = submit_mgr.check_submit_cooldown(last_sub, settings.SUBMIT_COOLDOWN_SECONDS)
    if not eligible:
        raise HTTPException(
            status_code=429,
            detail=f"Cooldown 5 menit aktif. Tunggu {rem} detik lagi sebelum submission baru.",
        )

    now = now_utc()
    st = _read_local_state(seed)
    st["status"] = "SUBMITTED"
    st["portal_submission_id"] = portal_submission_id
    st["submitted_at"] = now.isoformat()
    _write_local_state(seed, st)

    if _use_db():
        try:
            with get_sync_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE h303_submissions
                        SET status = 'SUBMITTED',
                            portal_submission_id = %s,
                            submitted_at = %s,
                            next_eligible_submit_at = %s + INTERVAL '300 seconds',
                            updated_at = NOW()
                        WHERE seed_domain = %s;
                        """,
                        (portal_submission_id, now, now, seed),
                    )
                conn.commit()
        except Exception:
            pass

    return JSONResponse({"status": "SUBMITTED", "seed_domain": seed, "submitted_at": now.isoformat()})


@app.post("/clusters/{seed}/mark-updated")
async def mark_updated(seed: str) -> JSONResponse:
    settings = get_settings()
    last_sub = await asyncio.to_thread(_get_global_last_submitted_sync)
    cool_ok, rem = submit_mgr.check_submit_cooldown(last_sub, settings.SUBMIT_COOLDOWN_SECONDS)
    if not cool_ok:
        raise HTTPException(
            status_code=429,
            detail=f"Cooldown 5 menit aktif (berlaku untuk submit baru maupun update). Tunggu {rem} detik lagi.",
        )

    sub_rec = await asyncio.to_thread(_get_submission_record_sync, seed)
    current_count = int(sub_rec.get("update_count", 0))
    max_updates = int(sub_rec.get("max_updates", settings.MAX_UPDATES_PER_SUBMISSION))

    eligible, remaining = submit_mgr.check_update_quota(current_count, max_updates)
    if not eligible:
        raise HTTPException(
            status_code=400,
            detail=f"Batas maksimal {max_updates} kali update bukti telah tercapai.",
        )

    now = now_utc()
    new_count = current_count + 1
    st = _read_local_state(seed)
    st["update_count"] = new_count
    st["submitted_at"] = now.isoformat()
    _write_local_state(seed, st)

    if _use_db():
        try:
            with get_sync_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE h303_submissions
                        SET update_count = %s,
                            submitted_at = %s,
                            next_eligible_submit_at = %s + INTERVAL '300 seconds',
                            updated_at = NOW()
                        WHERE seed_domain = %s;
                        """,
                        (new_count, now, now, seed),
                    )
                conn.commit()
        except Exception:
            pass

    return JSONResponse(
        {
            "status": "UPDATED",
            "seed_domain": seed,
            "update_count": new_count,
            "remaining_updates": max(0, max_updates - new_count),
            "submitted_at": now.isoformat(),
        }
    )
