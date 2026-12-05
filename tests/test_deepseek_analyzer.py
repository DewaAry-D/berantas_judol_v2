"""Stage 5 tests: 03_deepseek_analyzer hallucination gate, SHA-256 cache hit, and deterministic fallback."""

from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.config import get_settings
from src.models.claims import ClaimsDetailDocument, ClaimsDocument

analyzer = importlib.import_module("src.pipeline.03_deepseek_analyzer")


def _write_sample_dump(evidence_root: Path, seed: str = "contohjudol.com") -> None:
    raw_dir = evidence_root / seed / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    body = "Slot Gacor Terpercaya Link Alternatif mirror.example Bank BCA 1122334455"
    sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    dump = {
        "seed_domain": seed,
        "tier": "FLAGSHIP",
        "clock": {"wib": "2026-12-05T13:00:00+07:00", "utc": "2026-12-05T06:00:00+00:00"},
        "vantage_point": "ID-Residential-Direct",
        "user_agent": "Mozilla/5.0",
        "raw_http": {
            "home": {
                "url": f"https://{seed}/",
                "final_url": f"https://{seed}/",
                "status_code": 200,
                "response_sha256": sha,
                "text": body,
            }
        },
        "rendered_dom": {"home": f"<html><body>{body}</body></html>"},
        "xhr_json": [{"bank": "BCA", "account": "1122334455"}],
        "qris_results": [],
        "passive_exposures": {},
        "osint": {"dns": {"a_records": ["1.2.3.4"], "ns_records": ["ns1.example.net"]}},
        "urlscan": {"permalink": "https://urlscan.io/result/test-uuid/"},
    }
    (raw_dir / "http_osint_dump.json").write_text(json.dumps(dump), encoding="utf-8")


@pytest.mark.asyncio
async def test_analyzer_rejects_ai_hallucination_and_hits_cache(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("EVIDENCE_LOCAL_DIR", str(tmp_path))
    monkeypatch.setenv("NETRA_API_KEY", "sk-netra-valid-test-key-123456")
    monkeypatch.setenv("NETRA_BASE_URL", "https://api.netra.sh/v1")
    monkeypatch.setenv("NETRA_MODEL", "deepseek/deepseek-v4.1-flash:uncensored")
    monkeypatch.setenv("AI_CACHE_ENABLED", "true")
    get_settings.cache_clear()

    _write_sample_dump(tmp_path, "contohjudol.com")

    call_counter = {"n": 0}

    class FakeCompletions:
        async def create(self, **kwargs):
            call_counter["n"] += 1
            prompt = kwargs["messages"][0]["content"]
            if "INPUT BUKTI" in prompt:
                payload = {
                    "executive_summary": "Situs contohjudol.com memakai rekening BCA 1122334455.",
                    "findings": [
                        {
                            "item_code": "PAY_BANK",
                            "provider": "BCA",
                            "account_number": "1122334455",
                            "evidence_anchor": "1122334455",
                            "evidence_excerpt": "Bank BCA 1122334455 ditemukan pada halaman.",
                            "source_url": "https://contohjudol.com/deposit",
                        },
                        {
                            "item_code": "PAY_EWALLET",
                            "provider": "DANA",
                            "account_number": "9999999999",  # HALUSINASI AI!
                            "evidence_anchor": "9999999999",
                            "evidence_excerpt": "DANA 9999999999 fiktif.",
                            "source_url": "https://contohjudol.com/deposit",
                        },
                    ],
                }
                return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(payload)))])
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="ABUSE DRAFT OK"))])

    class FakeAsyncOpenAI:
        def __init__(self, **kwargs):
            self.chat = SimpleNamespace(completions=FakeCompletions())

    monkeypatch.setattr(analyzer, "AsyncOpenAI", FakeAsyncOpenAI)

    try:
        res1 = await analyzer.analyze_cluster(
            "contohjudol.com",
            cluster_domains=["contohjudol.com", "mirror1.example", "mirror2.example"],
            signal_classes=["content_tracker", "payment"],
        )
        assert call_counter["n"] == 2
        assert res1["cache_hit"] is False
        assert res1["dropped_count"] == 1  # DANA 9999999999 wajib dibuang!

        detail_text = (tmp_path / "contohjudol.com" / "claims_detail.json").read_text(encoding="utf-8")
        assert "9999999999" not in detail_text
        assert "1122334455" in detail_text
        detail_doc = ClaimsDetailDocument.model_validate_json(detail_text)
        detail_doc.validate_ready_for_submission()

        portal_text = (tmp_path / "contohjudol.com" / "claims.json").read_text(encoding="utf-8")
        portal_doc = ClaimsDocument.model_validate_json(portal_text)
        assert "deepseek/deepseek-v4.1-flash:uncensored" in portal_doc.ai_used[0]
        assert any(c.item_code == "EVID_ACTIVE" and c.evidence_page == 3 for c in portal_doc.claims)

        # Run ke-2 wajib cache hit -> 0 API call baru!
        res2 = await analyzer.analyze_cluster(
            "contohjudol.com",
            cluster_domains=["contohjudol.com", "mirror1.example", "mirror2.example"],
            signal_classes=["content_tracker", "payment"],
        )
        assert res2["cache_hit"] is True
        assert call_counter["n"] == 2
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_analyzer_deterministic_fallback_without_netra_key(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("EVIDENCE_LOCAL_DIR", str(tmp_path))
    monkeypatch.setenv("NETRA_API_KEY", "")
    monkeypatch.setenv("NETRA_BASE_URL", "https://api.netra.sh/v1")
    monkeypatch.setenv("NETRA_MODEL", "deepseek/deepseek-v4.1-flash:uncensored")
    monkeypatch.setenv("AI_FALLBACK_DETERMINISTIC", "true")
    get_settings.cache_clear()

    _write_sample_dump(tmp_path, "fallbackjudol.com")

    try:
        res = await analyzer.analyze_cluster(
            "fallbackjudol.com",
            cluster_domains=["fallbackjudol.com", "fb2.example", "fb3.example"],
            signal_classes=["content_tracker", "payment"],
        )
        assert res["fallback_used"] is True
        assert res["claims_count"] >= 3
        claims_doc: ClaimsDetailDocument = res["claims_doc"]
        claims_doc.validate_ready_for_submission()
        assert (tmp_path / "fallbackjudol.com" / "abuse_draft.txt").exists()
    finally:
        get_settings.cache_clear()
