"""Stage 7 tests: Web QA (lock rebuild, human QA gate, 300s cooldown, 5x update limit) & Independent Verifier."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from PIL import Image

from src.config import get_settings
from src.models.claims import AiUsedMeta, ClaimsDetailDocument
from src.utils.time_utils import now_wib_iso
from src.web import app as web_app

verifier = importlib.import_module("src.pipeline.06_independent_verifier")


def _seed_local_cluster(evidence_root: Path, seed: str = "qa-test.example") -> ClaimsDetailDocument:
    seed_dir = evidence_root / seed
    raw_dir = seed_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    for name in ("ss_01_home.jpg", "ss_02_linkalt.jpg", "ss_03_deposit.jpg"):
        Image.new("RGB", (320, 180), color=(20, 40, 80)).save(raw_dir / name, format="JPEG")

    sha = hashlib.sha256(b"Slot Gacor 88").hexdigest()
    claims = ClaimsDetailDocument(
        schema_version="1.0",
        submission_id="H303-QA-01",
        seed_domain=seed,
        category_claim="judol",
        found_at=now_wib_iso(),
        vantage_point="ID-Residential-Direct",
        user_agent="Mozilla/5.0",
        ai_used=AiUsedMeta(),
        cluster_domains=[seed, "m1.example", "m2.example"],
        signal_classes=["content_tracker", "payment"],
        estimated_points_raw=4,
        estimated_points_capped=4,
        items=[
            {
                "item_code": "EVID_BASIC",
                "claim_class": "AUTO",
                "points": 1,
                "enabled": True,
                "evidence_page": 3,
                "evidence_excerpt": "Halaman utama qa-test.example aktif HTTP 200.",
                "source_url": f"https://{seed}/",
                "repro_command": f"curl.exe -sSI https://{seed}/",
                "response_sha256": sha,
                "verified_by_gate": True,
            },
            {
                "item_code": "KLASTER_3",
                "claim_class": "AUTO",
                "points": 3,
                "enabled": True,
                "evidence_page": 5,
                "evidence_excerpt": "Klaster berisi 3 domain aktif.",
                "source_url": f"https://{seed}/",
                "repro_command": f"curl.exe -sSI https://{seed}/",
                "response_sha256": sha,
                "verified_by_gate": True,
            },
        ],
    )
    portal = claims.to_portal_claims(team="TIM_TEST", contact="ketua@example.com")
    (seed_dir / "claims_detail.json").write_text(claims.model_dump_json(indent=2), encoding="utf-8")
    (seed_dir / "claims.json").write_text(portal.model_dump_json(indent=2), encoding="utf-8")
    (seed_dir / "analysis.json").write_text(json.dumps({"executive_summary": f"Ringkasan {seed}"}), encoding="utf-8")
    (seed_dir / "abuse_draft.txt").write_text("Draft abuse", encoding="utf-8")
    (raw_dir / "http_osint_dump.json").write_text(json.dumps({"tier": "FLAGSHIP", "osint": {}, "urlscan": {}}), encoding="utf-8")
    (raw_dir / "meta.json").write_text(json.dumps({"screenshots": {}}), encoding="utf-8")
    return claims


@pytest.mark.asyncio
async def test_web_qa_concurrent_rebuild_download_guard_cooldown_and_updates(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("EVIDENCE_LOCAL_DIR", str(tmp_path))
    monkeypatch.setenv("DATABASE_URL", "")  # Uji mode lokal terisolasi tanpa mengubah DB live
    monkeypatch.setenv("NETRA_BASE_URL", "https://api.netra.sh/v1")
    monkeypatch.setenv("NETRA_MODEL", "deepseek/deepseek-v4.1-flash:uncensored")
    get_settings.cache_clear()

    seed = "qa-test.example"
    _seed_local_cluster(tmp_path, seed)

    try:
        transport = httpx.ASGITransport(app=web_app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Dashboard & detail
            r_idx = await client.get("/")
            assert r_idx.status_code == 200 and seed in r_idx.text
            r_det = await client.get(f"/clusters/{seed}")
            assert r_det.status_code == 200

            # 2. Download wajib ditolak saat human_qa_passed=False
            r_dl_fail = await client.get(f"/clusters/{seed}/download")
            assert r_dl_fail.status_code == 403

            # 3. 2 request /rebuild bersamaan ter-serialisasi rapi oleh asyncio.Lock
            r1, r2 = await asyncio.gather(
                client.post(f"/clusters/{seed}/rebuild?skip_r2=true"),
                client.post(f"/clusters/{seed}/rebuild?skip_r2=true"),
            )
            assert r1.status_code == 200 and r1.json()["page_count"] == 10
            assert r2.status_code == 200 and r2.json()["page_count"] == 10
            assert (tmp_path / seed / "dossier.pdf").exists()

            # 4. Centang Human Spot-Check + input tiket ACT_TICKET -> Download ZIP sukses
            r_qa = await client.post(
                f"/clusters/{seed}/qa",
                data={
                    "human_qa_passed": "true",
                    "human_qa_notes": "Clean SS",
                    "ticket_item_code": "ACT_TICKET",
                    "ticket_ref_id": "CF-2026-1001",
                    "enabled_codes": ["EVID_BASIC", "KLASTER_3"],
                },
                follow_redirects=False,
            )
            assert r_qa.status_code == 303

            # Rebuild setelah tambah tiket agar halaman 9 sinkron dengan ref_id baru
            r_reb = await client.post(f"/clusters/{seed}/rebuild?skip_r2=true")
            assert r_reb.status_code == 200

            r_dl_ok = await client.get(f"/clusters/{seed}/download")
            assert r_dl_ok.status_code == 200
            zip_out = tmp_path / "downloaded.zip"
            zip_out.write_bytes(r_dl_ok.content)
            with zipfile.ZipFile(zip_out) as zf:
                assert set(zf.namelist()) == {"dossier.pdf", "claims.json"}
                zip_claims = json.loads(zf.read("claims.json").decode("utf-8"))
                ticket_entries = [c for c in zip_claims["claims"] if c["item_code"] == "ACT_TICKET"]
                assert len(ticket_entries) == 1
                assert ticket_entries[0]["ref_id"] == "CF-2026-1001"

            # 5. Mark submitted -> submission ke-2 & update dalam < 300s wajib ditolak 429
            r_sub1 = await client.post(f"/clusters/{seed}/mark-submitted", data={"portal_submission_id": "SUB-1"})
            assert r_sub1.status_code == 200
            r_sub2 = await client.post(f"/clusters/{seed}/mark-submitted", data={"portal_submission_id": "SUB-2"})
            assert r_sub2.status_code == 429
            ru_cool = await client.post(f"/clusters/{seed}/mark-updated")
            assert ru_cool.status_code == 429

            # 6. Mark updated setelah cooldown lewat -> maks 5x, percobaan ke-6 wajib ditolak 400
            state_file = tmp_path / seed / "qa_state.json"
            for i in range(1, 6):
                st = json.loads(state_file.read_text(encoding="utf-8"))
                st["submitted_at"] = "2026-12-05T00:00:00+00:00"
                state_file.write_text(json.dumps(st), encoding="utf-8")
                ru = await client.post(f"/clusters/{seed}/mark-updated")
                assert ru.status_code == 200
                assert ru.json()["update_count"] == i

            st = json.loads(state_file.read_text(encoding="utf-8"))
            st["submitted_at"] = "2026-12-05T00:00:00+00:00"
            state_file.write_text(json.dumps(st), encoding="utf-8")
            ru_6 = await client.post(f"/clusters/{seed}/mark-updated")
            assert ru_6.status_code == 400
    finally:
        get_settings.cache_clear()


class _VerifierMockHandler(BaseHTTPRequestHandler):
    status_code_to_send = 200

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_HEAD(self) -> None:
        self.send_response(self.status_code_to_send)
        self.end_headers()

    def do_GET(self) -> None:
        body = b"<html><body>Slot Gacor 88</body></html>"
        self.send_response(self.status_code_to_send)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.asyncio
async def test_independent_verifier_pass_and_fail(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("EVIDENCE_LOCAL_DIR", str(tmp_path))
    monkeypatch.setenv("NETRA_BASE_URL", "https://api.netra.sh/v1")
    monkeypatch.setenv("NETRA_MODEL", "deepseek/deepseek-v4.1-flash:uncensored")
    get_settings.cache_clear()
    seed = "qa-test.example"
    _seed_local_cluster(tmp_path, seed)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _VerifierMockHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        _VerifierMockHandler.status_code_to_send = 200
        res_ok = await verifier.verify_cluster_independently(
            seed, base_url=f"http://127.0.0.1:{port}", skip_dns=True
        )
        assert res_ok["passed"] is True
        assert res_ok["status"] == "VERIFIED"

        _VerifierMockHandler.status_code_to_send = 500
        res_fail = await verifier.verify_cluster_independently(
            seed, base_url=f"http://127.0.0.1:{port}", skip_dns=True
        )
        assert res_fail["passed"] is False
        assert res_fail["status"] == "REVERIFY_FAILED"
    finally:
        server.shutdown()
        server.server_close()
        get_settings.cache_clear()
