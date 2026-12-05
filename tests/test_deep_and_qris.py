"""Stage 2 tests: deterministic DEEP_* validators and OpenCV QRIS EMVCo decoder."""

from __future__ import annotations

import cv2
import numpy as np
import pytest

from src.utils.deep_validator import validate_deep_finding
from src.utils.qris_decoder import _crc16_ccitt, decode_qris_image, parse_emvco_tlv


def test_deep_validator_rejects_soft_404_html() -> None:
    soft_404 = "<!DOCTYPE html><html><title>404 Not Found</title><body>Halaman tidak ditemukan</body></html>"
    for code in ("DEEP_ENV", "DEEP_GIT", "DEEP_LOG", "DEEP_SQL", "DEEP_SOURCEMAP"):
        res = validate_deep_finding(code, 200, "text/html", soft_404)
        assert res.valid is False, f"{code} seharusnya menolak soft-404 HTML"


def test_deep_validator_accepts_valid_signatures_and_redacts() -> None:
    env_res = validate_deep_finding(
        "DEEP_ENV",
        200,
        "text/plain",
        "APP_NAME=Slot88\nAPP_KEY=base64:abcdef123456\nDB_PASSWORD=mysecret\n",
    )
    assert env_res.valid is True
    assert "abcdef123456" not in env_res.redacted_excerpt
    assert "REDACTED_SHA256:" in env_res.redacted_excerpt

    git_res = validate_deep_finding(
        "DEEP_GIT",
        200,
        "text/plain",
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n",
    )
    assert git_res.valid is True

    log_res = validate_deep_finding(
        "DEEP_LOG",
        200,
        "text/plain",
        "[2026-12-05 10:15:00] production.ERROR: SQLSTATE[28000] DB_PASSWORD=leak\n",
    )
    assert log_res.valid is True

    sql_res = validate_deep_finding(
        "DEEP_SQL",
        206,
        "text/plain",
        "-- MySQL dump 10.13\nCREATE TABLE `users` (`id` int);\n",
    )
    assert sql_res.valid is True

    dir_res = validate_deep_finding(
        "DEEP_DIRLIST",
        200,
        "text/html",
        "<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1></body></html>",
    )
    assert dir_res.valid is True

    map_res = validate_deep_finding(
        "DEEP_SOURCEMAP",
        200,
        "application/json",
        '{"version":3,"sources":["webpack:///src/app.js"],"mappings":"AAAA"}',
    )
    assert map_res.valid is True

    pma_res = validate_deep_finding(
        "DEEP_PMA",
        200,
        "text/html",
        '<html><head><title>phpMyAdmin</title></head><body><input name="pma_username"></body></html>',
    )
    assert pma_res.valid is True


def _build_qris_payload(nmid: str, merchant_name: str, city: str) -> str:
    def tlv(tag: str, val: str) -> str:
        return f"{tag}{len(val):02d}{val}"

    tag26 = tlv("00", "ID.CO.QRIS.WWW") + tlv("01", "936000140000123456") + tlv("02", nmid) + tlv("03", "UMI")
    body = (
        tlv("00", "01")
        + tlv("01", "11")
        + tlv("26", tag26)
        + tlv("52", "5499")
        + tlv("53", "360")
        + tlv("58", "ID")
        + tlv("59", merchant_name)
        + tlv("60", city)
        + "6304"
    )
    crc = _crc16_ccitt(body.encode("ascii"))
    return body + crc


def test_qris_emvco_tlv_and_opencv_roundtrip() -> None:
    payload = _build_qris_payload("ID1020304050607", "TOKO BERKAH JAYA", "JAKARTA")
    parsed = parse_emvco_tlv(payload)
    assert parsed is not None
    assert parsed["nmid"] == "ID1020304050607"
    assert parsed["merchant_name"] == "TOKO BERKAH JAYA"
    assert parsed["merchant_city"] == "JAKARTA"
    assert parsed["crc_valid"] is True

    # Uji roundtrip encode -> decode lewat OpenCV jika QRCodeEncoder tersedia di build opencv
    if hasattr(cv2, "QRCodeEncoder_create"):
        encoder = cv2.QRCodeEncoder_create()
        qr_mat = encoder.encode(payload)
        # Scale up & pad white quiet zone
        scaled = cv2.resize(qr_mat, (300, 300), interpolation=cv2.INTER_NEAREST)
        ok, buf = cv2.imencode(".png", scaled)
        assert ok is True
        decoded = decode_qris_image(buf.tobytes())
        assert decoded is not None
        assert decoded["nmid"] == "ID1020304050607"
        assert decoded["crc_valid"] is True

    assert decode_qris_image(b"not-an-image") is None
