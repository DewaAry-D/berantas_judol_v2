"""Stage 2 tests: redactor, time_utils, eTLD+1 normalization, block detector, and size-capped Range probe."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx
from PIL import Image

from src.utils.http_client import (
    build_async_client,
    detect_block_or_captcha,
    extract_etld_plus_one,
    safe_probe_range,
)
from src.utils.redactor import has_unredacted_secret, redact_image_regions, redact_text
from src.utils.time_utils import get_clock_context, now_utc_iso, now_wib_iso


def test_time_utils_iso_offsets() -> None:
    wib = now_wib_iso()
    utc = now_utc_iso()
    ctx = get_clock_context()
    assert wib.endswith("+07:00")
    assert utc.endswith("+00:00")
    assert ctx["wib"].endswith("+07:00")
    assert ctx["utc"].endswith("+00:00")
    assert "host_tz" in ctx and "host_local" in ctx


def test_redactor_masks_secrets_and_victim_pii() -> None:
    raw = (
        "APP_NAME=JudolApp\n"
        "APP_KEY=base64:secret1234567890abcdef\n"
        "DB_PASSWORD=SuperSecretPass!\n"
        "DATABASE_URL=postgres://admin:rahasia99@db.internal:5432/prod\n"
        "NIK korban: 3201012345670001\n"
        "HP: 081234567890\n"
        "Email: korban.user@gmail.com\n"
        "Abuse: abuse@contohjudol.com\n"
    )
    assert has_unredacted_secret(raw) is True

    redacted, tags = redact_text(
        raw,
        redact_pii=True,
        allowed_email_domains={"contohjudol.com"},
    )
    assert "secret1234567890abcdef" not in redacted
    assert "SuperSecretPass!" not in redacted
    assert "rahasia99" not in redacted
    assert "3201012345670001" not in redacted
    assert "081234567890" not in redacted
    assert "korban.user@gmail.com" not in redacted
    assert "abuse@contohjudol.com" in redacted
    assert "REDACTED_SHA256:" in redacted
    assert "PII:NIK" in tags
    assert "PII:PHONE" in tags
    assert "PII:EMAIL" in tags
    assert has_unredacted_secret(redacted) is False


def test_redactor_image_regions(tmp_path: Path) -> None:
    src = tmp_path / "raw.jpg"
    dst = tmp_path / "redacted.jpg"
    Image.new("RGB", (200, 100), color=(255, 255, 255)).save(src)
    redact_image_regions(src, [(10, 10, 100, 50)], output_path=dst, mode="mask")
    assert dst.exists()
    with Image.open(dst) as img:
        pixel = img.getpixel((50, 30))
        assert pixel[0] < 40 and pixel[1] < 40 and pixel[2] < 40


def test_etld_plus_one_and_block_detection() -> None:
    assert extract_etld_plus_one("HTTPS://WWW.Sub.ContohJudol.COM:8443/deposit?ref=1") == "contohjudol.com"
    assert extract_etld_plus_one("login.slot88.co.id/home") == "slot88.co.id"

    assert detect_block_or_captcha(403, "Just a moment...", "cf-browser-verification", "https://a.com/") is not None
    assert detect_block_or_captcha(200, "TrustPositif", "Situs ini diblokir Komdigi", "https://trustpositif.komdigi.go.id/") is not None
    assert detect_block_or_captcha(200, "Slot Gacor 88", "Selamat datang member baru", "https://a.com/") is None


@pytest.mark.asyncio
async def test_safe_probe_range_stops_10mb_backup_sql_at_4kb() -> None:
    # Simulasi server mengabaikan header Range dan mengirim 10 MB data SQL
    huge_payload = b"-- MySQL dump 10.13\n" + (b"INSERT INTO users VALUES (1,'a');\n" * 300000)
    assert len(huge_payload) > 9_000_000

    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.head("https://target-test.example/backup.sql").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "text/plain", "content-length": str(len(huge_payload))},
            )
        )
        mock_router.get("https://target-test.example/backup.sql").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                content=huge_payload,
            )
        )

        async with build_async_client() as client:
            res = await safe_probe_range(client, "https://target-test.example/backup.sql", max_bytes=4096)

    assert res.status_code == 200
    assert len(res.raw_bytes) == 4096
    assert res.truncated is True
    assert res.head_only is False
    assert "-- MySQL dump" in res.text_preview


@pytest.mark.asyncio
async def test_safe_probe_skips_huge_binary_zip_on_head() -> None:
    with respx.mock(assert_all_called=False) as mock_router:
        mock_router.head("https://target-test.example/backup.zip").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "application/zip", "content-length": "52428800"},
            )
        )
        async with build_async_client() as client:
            res = await safe_probe_range(client, "https://target-test.example/backup.zip", max_bytes=4096)

    assert res.head_only is True
    assert res.raw_bytes == b""
    assert res.content_length == 52428800
