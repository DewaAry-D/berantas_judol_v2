"""Stage 6 tests: 04_build_dossier 10-page PDF generation, overflow guard, and validator."""

from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path

import pytest
from PIL import Image

from src.config import get_settings
from src.models.claims import AiUsedMeta, ClaimsDetailDocument
from src.utils.pdf_validator import validate_dossier_pdf

builder = importlib.import_module("src.pipeline.04_build_dossier")


@pytest.mark.asyncio
async def test_build_dossier_creates_valid_10_page_pdf_even_with_large_whois(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("EVIDENCE_LOCAL_DIR", str(tmp_path))
    monkeypatch.setenv("NETRA_BASE_URL", "https://api.netra.sh/v1")
    monkeypatch.setenv("NETRA_MODEL", "deepseek/deepseek-v4.1-flash:uncensored")
    get_settings.cache_clear()

    seed = "dossier-test.example"
    seed_dir = tmp_path / seed
    raw_dir = seed_dir / "raw"
    raw_dir.mkdir(parents=True)

    # Buat screenshot dummy JPEG
    for name in ("ss_01_home.jpg", "ss_02_linkalt.jpg", "ss_03_deposit.jpg"):
        Image.new("RGB", (640, 360), color=(30, 60, 120)).save(raw_dir / name, format="JPEG")

    sha = hashlib.sha256(b"sample-http").hexdigest()
    claims = ClaimsDetailDocument(
        schema_version="1.0",
        submission_id="H303-DOSSIER-01",
        seed_domain=seed,
        category_claim="judol",
        found_at="2026-12-05T13:30:00+07:00",
        vantage_point="ID-Residential-Direct",
        user_agent="Mozilla/5.0",
        ai_used=AiUsedMeta(),
        cluster_domains=[seed, "mirror1.example", "mirror2.example"],
        signal_classes=["content_tracker", "payment"],
        estimated_points_raw=11,
        estimated_points_capped=11,
        items=[
            {
                "item_code": "EVID_BASIC",
                "claim_class": "AUTO",
                "points": 1,
                "enabled": True,
                "evidence_page": 3,
                "evidence_excerpt": "Halaman utama dossier-test.example aktif HTTP 200.",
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
                "evidence_excerpt": "Klaster berisi 3 domain aktif milik operator yang sama.",
                "source_url": f"https://{seed}/",
                "repro_command": f"curl.exe -sSI https://{seed}/",
                "response_sha256": sha,
                "verified_by_gate": True,
            },
            {
                "item_code": "PAY_QRIS",
                "claim_class": "AUTO",
                "points": 4,
                "enabled": True,
                "evidence_page": 6,
                "evidence_excerpt": "QRIS NMID ID1020304050607 ter-decode.",
                "source_url": f"https://{seed}/deposit",
                "repro_command": f"curl.exe -sSI https://{seed}/deposit",
                "response_sha256": sha,
                "verified_by_gate": True,
            },
            {
                "item_code": "ADS_NETWORK",
                "claim_class": "AUTO",
                "points": 3,
                "enabled": True,
                "evidence_page": 7,
                "evidence_excerpt": "Tracker G-TEST12345 aktif pada halaman.",
                "source_url": f"https://{seed}/",
                "repro_command": f"curl.exe -sSI https://{seed}/",
                "response_sha256": sha,
                "verified_by_gate": True,
            },
        ],
    )
    # Recompute raw/capped accurately: 1 + 3 + 4 + 3 = 11
    claims = ClaimsDetailDocument(
        **{**claims.model_dump(), "estimated_points_raw": 11, "estimated_points_capped": 11}
    )
    portal_claims = claims.to_portal_claims(team="TIM_TEST", contact="ketua@example.com")

    (seed_dir / "claims_detail.json").write_text(claims.model_dump_json(indent=2), encoding="utf-8")
    (seed_dir / "claims.json").write_text(portal_claims.model_dump_json(indent=2), encoding="utf-8")
    (seed_dir / "analysis.json").write_text(
        json.dumps({"executive_summary": f"Ringkasan klaster {seed}."}), encoding="utf-8"
    )
    huge_whois = "Registrar: Example LLC\n" + ("Nameserver: ns1.example.net\n" * 600)
    dump = {
        "tier": "FLAGSHIP",
        "clock": {"wib": "2026-12-05T13:30:00+07:00", "utc": "2026-12-05T06:30:00+00:00", "host_tz": "Asia/Makassar", "host_local": "2026-12-05T14:30:00+08:00"},
        "osint": {"curl": {"raw_output": "HTTP/2 200"}, "dns": {"method": "dnspython@1.1.1.1", "raw_output": "A: 1.2.3.4"}, "whois": {"method": "rdap_https", "raw_output": huge_whois}},
        "urlscan": {"status": "COMPLETED", "permalink": "https://urlscan.io/result/uuid-123/"},
        "qris_results": [{"nmid": "ID1020304050607", "merchant_name": "TOKO TEST"}],
        "xhr_json": [{"bank": "BCA", "account": "1122334455"}],
    }
    (raw_dir / "http_osint_dump.json").write_text(json.dumps(dump), encoding="utf-8")
    (raw_dir / "meta.json").write_text(json.dumps({"screenshots": {}}), encoding="utf-8")

    try:
        res = await builder.build_dossier(seed, skip_r2=True)
    finally:
        get_settings.cache_clear()

    pdf_path = Path(res["pdf_path"])
    assert pdf_path.exists()
    assert res["page_count"] == 10
    assert res["size_bytes"] < 25 * 1024 * 1024

    val = validate_dossier_pdf(pdf_path, claims, require_full_page2_json=True)
    assert val.valid is True, f"Validator errors: {val.errors}"
