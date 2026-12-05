"""Stage 8 End-to-End Integration Test: Miner -> Collector -> Analyzer -> Builder -> Verifier -> Web QA ZIP."""

from __future__ import annotations

import importlib
import json
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from src.config import get_settings
from src.models.cluster import DomainFingerprint
from src.utils.pdf_validator import validate_dossier_pdf
from src.utils.redactor import has_unredacted_secret
from src.web import app as web_app

miner = importlib.import_module("src.pipeline.01_cluster_miner")
collector = importlib.import_module("src.pipeline.02_evidence_collector")
analyzer = importlib.import_module("src.pipeline.03_deepseek_analyzer")
builder = importlib.import_module("src.pipeline.04_build_dossier")
verifier = importlib.import_module("src.pipeline.06_independent_verifier")


class _E2EMockServer(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()

    def do_GET(self) -> None:
        if self.path == "/":
            body = (
                "<html><head><title>E2E Slot Gacor 88</title></head>"
                "<body><h1>Slot Online Gacor Maxwin</h1>"
                "<a href='/link-alternatif'>Link Alternatif</a></body></html>"
            ).encode("utf-8")
            self._send(200, "text/html", body)
        elif self.path == "/link-alternatif":
            body = (
                "<html><head><title>Link Alternatif</title></head>"
                "<body><p>Link alternatif resmi: e2e-mirror1.example, e2e-mirror2.example</p></body></html>"
            ).encode("utf-8")
            self._send(200, "text/html", body)
        elif self.path == "/deposit":
            body = (
                "<html><head><title>Deposit</title></head><body>"
                "<div id='pay'>Loading</div>"
                "<script>fetch('/api/pay').then(r=>r.json()).then(d=>{"
                "document.getElementById('pay').innerText = d.bank + ' ' + d.account;"
                "});</script></body></html>"
            ).encode("utf-8")
            self._send(200, "text/html", body)
        elif self.path == "/api/pay":
            body = json.dumps({"bank": "BCA", "account": "4455667788"}).encode("utf-8")
            self._send(200, "application/json", body)
        elif self.path == "/.env":
            body = b"APP_NAME=E2ESlot\nAPP_KEY=base64:secretE2EKey99\nDB_PASSWORD=passE2ESuper\n"
            self._send(200, "text/plain", body)
        else:
            self._send(404, "text/plain", b"Not Found")

    def _send(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.asyncio
async def test_full_pipeline_end_to_end(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("EVIDENCE_LOCAL_DIR", str(tmp_path))
    monkeypatch.setenv("DATABASE_URL", "")
    monkeypatch.setenv("NETRA_API_KEY", "sk-netra-e2e-test-key-123456")
    monkeypatch.setenv("NETRA_BASE_URL", "https://api.netra.sh/v1")
    monkeypatch.setenv("NETRA_MODEL", "deepseek/deepseek-v4.1-flash:uncensored")
    monkeypatch.setenv("SCREENSHOT_STRIP_BANNER", "true")
    get_settings.cache_clear()

    seed = "e2e-judol.example"

    # 1. Stage 01: Cluster Miner (mocked domain fingerprints)
    fps = [
        DomainFingerprint(
            domain=seed,
            http_status=200,
            payment_fingerprints=["QRIS:ID1020304050607"],
            san_domains=["cdn.e2e-op.net"],
            has_open_deposit=True,
            has_link_alt=True,
        ),
        DomainFingerprint(
            domain="e2e-mirror1.example",
            http_status=200,
            payment_fingerprints=["QRIS:ID1020304050607"],
            san_domains=["cdn.e2e-op.net"],
        ),
        DomainFingerprint(
            domain="e2e-mirror2.example",
            http_status=200,
            payment_fingerprints=["QRIS:ID1020304050607"],
            san_domains=["cdn.e2e-op.net"],
        ),
    ]
    clusters = miner.filter_signals_and_build_clusters(fps, min_domains=3, min_signal_classes=2)
    assert len(clusters) == 1
    assert clusters[0].seed_domain == seed
    assert clusters[0].tier == "FLAGSHIP"

    server = ThreadingHTTPServer(("127.0.0.1", 0), _E2EMockServer)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    # Mock Netra AI (mengandung 1 klaim valid + 1 halusinasi)
    class FakeCompletions:
        async def create(self, **kwargs):
            prompt = kwargs["messages"][0]["content"]
            if "INPUT BUKTI" in prompt:
                payload = {
                    "executive_summary": f"Klaster {seed} memakai rekening BCA 4455667788.",
                    "findings": [
                        {
                            "item_code": "PAY_BANK",
                            "provider": "BCA",
                            "account_number": "4455667788",
                            "evidence_anchor": "4455667788",
                            "evidence_excerpt": "Rekening BCA 4455667788 ditemukan di XHR.",
                            "source_url": f"https://{seed}/deposit",
                        },
                        {
                            "item_code": "PAY_EWALLET",
                            "provider": "OVO",
                            "account_number": "7777777777",  # Halusinasi wajib ditolak!
                            "evidence_anchor": "7777777777",
                            "evidence_excerpt": "OVO 7777777777 fiktif.",
                            "source_url": f"https://{seed}/deposit",
                        },
                    ],
                }
                return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(payload)))])
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="E2E ABUSE DRAFT"))])

    class FakeAsyncOpenAI:
        def __init__(self, **kwargs):
            self.chat = SimpleNamespace(completions=FakeCompletions())

    monkeypatch.setattr(analyzer, "AsyncOpenAI", FakeAsyncOpenAI)

    try:
        # 2. Stage 02: Evidence Collector
        meta = await collector.collect_cluster_evidence(
            seed,
            tier="FACTORY",
            base_url=f"http://127.0.0.1:{port}",
            skip_osint=True,
            skip_urlscan=True,
        )
        assert "home" in meta["screenshots"]
        assert "deep" not in meta["screenshots"]

        # 3. Stage 03: DeepSeek Analyzer + Verification Gate
        an_res = await analyzer.analyze_cluster(
            seed,
            cluster_domains=[d.domain for d in clusters[0].domains],
            signal_classes=clusters[0].signal_classes,
        )
        assert an_res["dropped_count"] >= 1
        claims_doc = an_res["claims_doc"]
        claims_doc.validate_ready_for_submission()

        # 4. Stage 04: Build 10-page PDF + Validator
        build_res = await builder.build_dossier(seed, skip_r2=True)
        assert build_res["page_count"] == 10
        pdf_path = Path(build_res["pdf_path"])
        val = validate_dossier_pdf(pdf_path, claims_doc, require_full_page2_json=True)
        assert val.valid is True, f"PDF validator errors: {val.errors}"

        # Pastikan tidak ada secret mentah di seluruh JSON/dump
        dump_txt = (tmp_path / seed / "raw" / "http_osint_dump.json").read_text(encoding="utf-8")
        assert "secretE2EKey99" not in dump_txt
        assert "passE2ESuper" not in dump_txt
        assert has_unredacted_secret(dump_txt) is False

        # 5. Stage 06: Independent Verifier
        ver_res = await verifier.verify_cluster_independently(
            seed, base_url=f"http://127.0.0.1:{port}", skip_dns=True
        )
        assert ver_res["passed"] is True
        assert ver_res["status"] == "VERIFIED"

        # 6. Stage 05/Web QA: Human Spot-Check + Rebuild + Download ZIP
        transport = httpx.ASGITransport(app=web_app.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_qa = await client.post(
                f"/clusters/{seed}/qa",
                data={
                    "human_qa_passed": "true",
                    "human_qa_notes": "E2E Verified",
                    "ticket_item_code": "ACT_TICKET",
                    "ticket_ref_id": "CF-E2E-999",
                },
                follow_redirects=False,
            )
            assert r_qa.status_code == 303

            r_reb = await client.post(f"/clusters/{seed}/rebuild?skip_r2=true")
            assert r_reb.status_code == 200 and r_reb.json()["page_count"] == 10

            r_dl = await client.get(f"/clusters/{seed}/download")
            assert r_dl.status_code == 200
            zip_file = tmp_path / "e2e_sub.zip"
            zip_file.write_bytes(r_dl.content)
            with zipfile.ZipFile(zip_file) as zf:
                assert set(zf.namelist()) == {"dossier.pdf", "claims.json"}
    finally:
        server.shutdown()
        server.server_close()
        get_settings.cache_clear()
