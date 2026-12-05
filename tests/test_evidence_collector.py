"""Stage 4 tests: 02_evidence_collector XHR capture, QRIS decode, anti-captcha, and DEEP_* redaction."""

from __future__ import annotations

import importlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from src.config import get_settings
from src.utils.redactor import has_unredacted_secret

collector = importlib.import_module("src.pipeline.02_evidence_collector")


class _MockSiteHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_HEAD(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()

    def do_GET(self) -> None:
        if self.path == "/":
            body = (
                "<html><head><title>Slot Gacor 88</title></head>"
                "<body><h1>Daftar Slot Online Terpercaya</h1>"
                "<a href='/link-alternatif'>Link Alternatif</a></body></html>"
            ).encode("utf-8")
            self._send(200, "text/html", body)
        elif self.path == "/link-alternatif":
            body = (
                "<html><head><title>Link Alternatif</title></head>"
                "<body><p>Mirror resmi: mirror88.net</p></body></html>"
            ).encode("utf-8")
            self._send(200, "text/html", body)
        elif self.path == "/deposit":
            body = (
                "<html><head><title>Deposit</title></head><body>"
                "<div id='banks'>Loading...</div>"
                "<script>fetch('/api/deposit-banks').then(r=>r.json()).then(d=>{"
                "document.getElementById('banks').innerText = d.bank + ' ' + d.account;"
                "});</script></body></html>"
            ).encode("utf-8")
            self._send(200, "text/html", body)
        elif self.path == "/api/deposit-banks":
            body = json.dumps({"bank": "BCA", "account": "1122334455", "holder": "OPERASIONAL"}).encode("utf-8")
            self._send(200, "application/json", body)
        elif self.path == "/.env":
            body = b"APP_NAME=JudolSite\nAPP_KEY=base64:secretMentah123\nDB_PASSWORD=rahasiaSuper99\n"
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
async def test_collect_cluster_evidence_captures_xhr_and_redacts_deep(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("EVIDENCE_LOCAL_DIR", str(tmp_path))
    get_settings.cache_clear()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockSiteHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        meta = await collector.collect_cluster_evidence(
            "mockjudol.example",
            tier="FACTORY",
            base_url=f"http://127.0.0.1:{port}",
            skip_osint=True,
            skip_urlscan=True,
        )
    finally:
        server.shutdown()
        server.server_close()
        get_settings.cache_clear()

    raw_dir = tmp_path / "mockjudol.example" / "raw"
    assert (raw_dir / "ss_01_home.jpg").exists()
    assert (raw_dir / "ss_02_linkalt.jpg").exists()
    assert (raw_dir / "ss_03_deposit.jpg").exists()
    assert not (raw_dir / "ss_05_deep.jpg").exists()
    assert "home" in meta["screenshots"]
    assert "deep" not in meta["screenshots"]

    dump_text = (raw_dir / "http_osint_dump.json").read_text(encoding="utf-8")
    assert "secretMentah123" not in dump_text
    assert "rahasiaSuper99" not in dump_text
    assert has_unredacted_secret(dump_text) is False

    dump = json.loads(dump_text)
    assert any("1122334455" in json.dumps(x) for x in dump["xhr_json"])
    assert dump["passive_exposures"] == {}
