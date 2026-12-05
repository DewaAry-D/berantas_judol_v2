"""Stage 1 tests: config, JSON catalogs, Pydantic models, and Neon DB read-only/h303_*."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

import pytest
from pydantic import ValidationError

from src.config import Settings, load_item_catalog, load_scoring_rules, load_stoplist
from src.db import close_pool, fetch_ready_domains, get_sync_connection
from src.models.claims import AiUsedMeta, ClaimItem, ClaimsDetailDocument, ClaimsDocument
from src.models.cluster import DomainFingerprint

SAMPLE_SHA256 = hashlib.sha256(b"sample-http-body").hexdigest()


def _make_claim_item(
    item_code: str = "EVID_BASIC",
    claim_class: str = "AUTO",
    points: int = 1,
    verified_by_gate: bool = True,
    ref_id: str | None = None,
) -> dict[str, Any]:
    return {
        "item_code": item_code,
        "claim_class": claim_class,
        "points": points,
        "enabled": True,
        "evidence_page": 3,
        "evidence_excerpt": "Contoh bukti ter-redaksi pada halaman utama situs judol.",
        "source_url": "https://contohjudol.com/",
        "repro_command": "curl.exe -sSI https://contohjudol.com/",
        "response_sha256": SAMPLE_SHA256,
        "verified_by_gate": verified_by_gate,
        "ref_id": ref_id,
    }


def _make_valid_claims_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "submission_id": "H303-20261205-001",
        "seed_domain": "contohjudol.com",
        "category_claim": "judol",
        "found_at": "2026-12-05T13:00:00+07:00",
        "vantage_point": "ID-Residential-Direct",
        "user_agent": "Mozilla/5.0",
        "ai_used": AiUsedMeta().model_dump(),
        "cluster_domains": ["contohjudol.com", "mirrorjudol.net", "alternatifjudol.org"],
        "signal_classes": ["tracker", "payment"],
        "estimated_points_raw": 1,
        "estimated_points_capped": 1,
        "items": [_make_claim_item()],
    }
    payload.update(overrides)
    return payload


def test_json_configs_load_and_catalog_consistent() -> None:
    catalog = load_item_catalog()
    stoplist = load_stoplist()
    rules = load_scoring_rules()

    for required_code in (
        "EVID_BASIC",
        "LINK_ALT",
        "KLASTER_SIG2",
        "ADS_REDIRECT",
        "PAY_QRIS",
        "PAY_MAP",
        "ACT_TICKET",
        "ACT_NXDOMAIN",
    ):
        assert required_code in catalog
    assert not any(k.startswith("DEEP_") for k in catalog)

    assert "shared_ns_suffixes" in stoplist
    assert rules["cluster_cap_points"] == 20
    assert rules["submit_cooldown_seconds"] == 300


def test_settings_validators() -> None:
    with pytest.raises(ValidationError):
        Settings(NETRA_MAX_RPM=30)
    with pytest.raises(ValidationError):
        Settings(EXPECTED_PDF_PAGES=9)
    with pytest.raises(ValidationError):
        Settings(URLSCAN_VISIBILITY="public")
    with pytest.raises(ValidationError):
        Settings(NETRA_BASE_URL="https://api.tokenrouter.com/v1")
    with pytest.raises(ValidationError):
        Settings(NETRA_MODEL="deepseek/deepseek-v4.1-flash-1017-free")


@pytest.mark.parametrize(
    "bad_domain",
    [
        "ContohJudol.com",
        "www.contohjudol.com",
        "https://contohjudol.com",
        "contohjudol.com:8443",
        "contohjudol.com/deposit",
    ],
)
def test_claims_rejects_invalid_seed_domain(bad_domain: str) -> None:
    payload = _make_valid_claims_payload(
        seed_domain=bad_domain,
        cluster_domains=[bad_domain],
    )
    with pytest.raises(ValidationError):
        ClaimsDetailDocument(**payload)


def test_claims_rejects_unknown_item_and_naive_datetime() -> None:
    with pytest.raises(ValidationError):
        ClaimsDetailDocument(
            **_make_valid_claims_payload(
                items=[_make_claim_item(item_code="INVALID_CODE")],
            )
        )

    with pytest.raises(ValidationError):
        ClaimsDetailDocument(
            **_make_valid_claims_payload(
                found_at=datetime(2026, 12, 5, 13, 0, 0),  # naive tanpa offset
            )
        )


def test_claims_rejects_missing_ref_id_on_ticket() -> None:
    with pytest.raises(ValidationError):
        ClaimItem(
            **_make_claim_item(
                item_code="ACT_TICKET",
                claim_class="SEMI",
                points=3,
                ref_id=None,
            )
        )


def test_claims_cap_20_and_require_auto_item() -> None:
    items = [
        _make_claim_item("KLASTER_3", "AUTO", 3),
        _make_claim_item("KLASTER_10", "AUTO", 3),
        _make_claim_item("PAY_BANK", "AUTO", 4),
        _make_claim_item("PAY_EWALLET", "AUTO", 4),
        _make_claim_item("PAY_QRIS", "AUTO", 4),
        _make_claim_item("PAY_VA", "AUTO", 4),
    ]
    doc = ClaimsDetailDocument(
        **_make_valid_claims_payload(
            estimated_points_raw=22,
            estimated_points_capped=20,
            items=items,
        )
    )
    assert doc.estimated_points_capped == 20
    doc.validate_ready_for_submission()

    portal = doc.to_portal_claims(team="TIM_TES", contact="ketua@example.com")
    assert isinstance(portal, ClaimsDocument)
    assert "deepseek" in portal.ai_used[0].lower()
    assert "contohjudol.com" not in portal.cluster_claim
    assert len(portal.claims) == 6

    # Jika hanya SEMI tanpa AUTO yang lolos gate, harus gagal saat pre-submit check
    semi_only = ClaimsDetailDocument(
        **_make_valid_claims_payload(
            estimated_points_raw=3,
            estimated_points_capped=3,
            items=[_make_claim_item("ACT_TICKET", "SEMI", 3, verified_by_gate=True, ref_id="CF-123")],
        )
    )
    with pytest.raises(ValueError, match="minimal 1 item AUTO"):
        semi_only.validate_ready_for_submission()


def test_domain_fingerprint_validation() -> None:
    fp = DomainFingerprint(domain="example.com", payment_fingerprints=["QRIS:ID1020304050"])
    assert fp.domain == "example.com"
    with pytest.raises(ValidationError):
        DomainFingerprint(domain="www.example.com")


def _has_real_database_url() -> bool:
    settings = Settings()
    url = settings.DATABASE_URL
    return bool(url and "ep-your-project" not in url and "USER:PASSWORD" not in url)


@pytest.mark.asyncio
async def test_neon_readonly_urls_and_h303_tables() -> None:
    if not _has_real_database_url():
        pytest.skip("DATABASE_URL masih placeholder atau belum diisi di .env")

    try:
        rows = await fetch_ready_domains(limit=5)
        assert isinstance(rows, list)

        with get_sync_connection() as conn:
            with conn.cursor() as cur:
                # Pastikan 4 tabel h303_* sudah termigrasi
                cur.execute(
                    """
                    SELECT table_name
                    FROM information_schema.tables
                    WHERE table_schema = 'public'
                      AND table_name LIKE 'h303_%'
                    ORDER BY table_name;
                    """
                )
                tables = [r["table_name"] for r in cur.fetchall()]
                assert set(tables) >= {
                    "h303_clusters",
                    "h303_cluster_domains",
                    "h303_submissions",
                    "h303_pipeline_runs",
                }

                # Uji insert lalu rollback agar DB tetap bersih
                cur.execute("SAVEPOINT sp_test_h303;")
                cur.execute(
                    """
                    INSERT INTO h303_clusters (seed_domain, tier, domain_count, signal_classes)
                    VALUES ('__pytest_dummy__.example', 'FACTORY', 3, ARRAY['tracker','payment'])
                    RETURNING id;
                    """
                )
                inserted = cur.fetchone()
                assert inserted is not None and inserted["id"] > 0
                cur.execute("ROLLBACK TO SAVEPOINT sp_test_h303;")
            conn.rollback()
    finally:
        await close_pool()
