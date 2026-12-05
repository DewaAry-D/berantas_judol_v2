"""QRIS decoder using OpenCV QRCodeDetector (Windows-safe) and EMVCo TLV parser."""

from __future__ import annotations

from typing import Any

import cv2
import numpy as np


def _crc16_ccitt(data: bytes) -> str:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def _parse_tlv_map(raw: str) -> dict[str, str]:
    result: dict[str, str] = {}
    idx = 0
    n = len(raw)
    while idx + 4 <= n:
        tag = raw[idx : idx + 2]
        len_str = raw[idx + 2 : idx + 4]
        if not len_str.isdigit():
            break
        length = int(len_str)
        val_start = idx + 4
        val_end = val_start + length
        if val_end > n:
            break
        result[tag] = raw[val_start:val_end]
        idx = val_end
    return result


def parse_emvco_tlv(payload: str) -> dict[str, Any] | None:
    """Parse EMVCo QRIS TLV payload and extract NMID, merchant name, city, and CRC validity."""
    raw = (payload or "").strip()
    if not raw.startswith("0002"):
        return None

    top = _parse_tlv_map(raw)
    if "59" not in top or "63" not in top:
        return None

    # Verify CRC16 (tag 63 is always last 4 chars after '6304')
    crc_valid = False
    crc_pos = raw.rfind("6304")
    if crc_pos != -1 and len(raw) >= crc_pos + 8:
        expected_crc = _crc16_ccitt(raw[: crc_pos + 4].encode("ascii", errors="ignore"))
        crc_valid = expected_crc == raw[crc_pos + 4 : crc_pos + 8].upper()

    nmid: str | None = None
    acquirer_domain: str | None = None

    # QRIS stores merchant/NMID in tags 26-45 or tag 51 (sub-tag 01 or 02)
    for tag_num in list(range(26, 46)) + [51]:
        tkey = f"{tag_num:02d}"
        if tkey in top:
            sub = _parse_tlv_map(top[tkey])
            if not acquirer_domain and "00" in sub:
                acquirer_domain = sub["00"]
            for sub_key in ("02", "01"):
                cand = sub.get(sub_key, "")
                if cand.upper().startswith("ID") and len(cand) >= 10:
                    nmid = cand.upper()
                    break
            if not nmid and "01" in sub and sub["01"]:
                nmid = sub["01"]
            if nmid:
                break

    return {
        "raw_payload": raw,
        "nmid": nmid,
        "acquirer_domain": acquirer_domain,
        "mcc": top.get("52"),
        "country_code": top.get("58"),
        "merchant_name": top.get("59"),
        "merchant_city": top.get("60"),
        "crc_valid": crc_valid,
    }


def decode_qris_image(image_bytes: bytes) -> dict[str, Any] | None:
    """Decode QR code from image bytes via cv2.QRCodeDetector and parse as EMVCo QRIS."""
    if not image_bytes:
        return None
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return None

    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    if not data:
        # Retry with a white quiet-zone border in case web image is tightly cropped
        padded = cv2.copyMakeBorder(img, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=[255, 255, 255])
        data, _, _ = detector.detectAndDecode(padded)

    if not data:
        return None

    parsed = parse_emvco_tlv(data)
    if parsed is not None:
        return parsed
    return {"raw_payload": data, "nmid": None, "merchant_name": None, "crc_valid": False}
