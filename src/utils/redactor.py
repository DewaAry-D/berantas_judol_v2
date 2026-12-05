"""Secret and PII redaction utilities to prevent leaks in dumps, screenshots, and PDFs."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

_SENSITIVE_KEY_PATTERN = (
    r"(?:APP_KEY|DB_PASSWORD|DB_PASS|DB_USERNAME|DB_USER|"
    r"AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|R2_SECRET_ACCESS_KEY|"
    r"SECRET_KEY|JWT_SECRET|PRIVATE_KEY|API_KEY|API_SECRET|"
    r"ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|REDIS_PASSWORD|"
    r"MAIL_PASSWORD|PUSHER_APP_SECRET|CLIENT_SECRET|PASSWORD|PASSWD|SECRET|TOKEN)"
)

_ENV_KV_RE = re.compile(
    rf"(?im)^(\s*(?:export\s+)?[A-Z0-9_]*{_SENSITIVE_KEY_PATTERN}[A-Z0-9_]*\s*=\s*)(.+?)\s*$"
)
_JSON_KV_RE = re.compile(
    rf'(?i)(["\']?[A-Za-z0-9_]*{_SENSITIVE_KEY_PATTERN}[A-Za-z0-9_]*["\']?\s*[:=]\s*["\'])([^"\']+)(["\'])'
)
_CONN_STR_RE = re.compile(
    r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:)([^@\s]+)(@[^\s\"'<>]+)"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")

# Indonesian NIK (16 digits) & mobile numbers & personal emails
_NIK_RE = re.compile(r"(?<!\d)(\d{16})(?!\d)")
_PHONE_ID_RE = re.compile(r"(?<!\d)((?:\+62|62|0)8\d{8,11})(?!\d)")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+)\b")

_RAW_SECRET_CHECK_RE = re.compile(
    rf"(?im)^\s*[A-Z0-9_]*{_SENSITIVE_KEY_PATTERN}[A-Z0-9_]*\s*=\s*(?!REDACTED_SHA256:)(?!['\"]?REDACTED_SHA256:)(?!\s*$)\S+"
)


def _redacted_tag(raw_value: str) -> str:
    digest = hashlib.sha256(raw_value.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"REDACTED_SHA256:{digest}"


def redact_text(
    text: str,
    *,
    redact_pii: bool = True,
    allowed_email_domains: set[str] | None = None,
) -> tuple[str, list[str]]:
    """Mask secrets and optional victim PII in text; return (redacted_text, redaction_tags)."""
    if not text:
        return "", []

    tags: set[str] = set()
    out = text

    def _mask_env(match: re.Match[str]) -> str:
        prefix, value = match.group(1), match.group(2).strip()
        unquoted = value.strip("\"'")
        if not unquoted or unquoted.startswith("REDACTED_SHA256:") or unquoted.lower() in {"null", "none", "false", "true"}:
            return match.group(0)
        key_name = prefix.strip().rstrip("=").strip()
        tags.add(f"SECRET:{key_name}")
        return f"{prefix}{_redacted_tag(unquoted)}"

    out = _ENV_KV_RE.sub(_mask_env, out)

    def _mask_json(match: re.Match[str]) -> str:
        prefix, value, suffix = match.group(1), match.group(2), match.group(3)
        if value.startswith("REDACTED_SHA256:"):
            return match.group(0)
        tags.add("SECRET:JSON_CREDENTIAL")
        return f"{prefix}{_redacted_tag(value)}{suffix}"

    out = _JSON_KV_RE.sub(_mask_json, out)

    def _mask_conn(match: re.Match[str]) -> str:
        tags.add("SECRET:CONNECTION_STRING")
        return f"{match.group(1)}{_redacted_tag(match.group(2))}{match.group(3)}"

    out = _CONN_STR_RE.sub(_mask_conn, out)

    def _mask_jwt(match: re.Match[str]) -> str:
        tags.add("SECRET:JWT")
        return _redacted_tag(match.group(0))

    out = _JWT_RE.sub(_mask_jwt, out)

    if redact_pii:
        def _mask_nik(match: re.Match[str]) -> str:
            tags.add("PII:NIK")
            return _redacted_tag(match.group(1))

        def _mask_phone(match: re.Match[str]) -> str:
            tags.add("PII:PHONE")
            return _redacted_tag(match.group(1))

        def _mask_email(match: re.Match[str]) -> str:
            email = match.group(1)
            domain = email.split("@", 1)[1].lower()
            if allowed_email_domains and domain in allowed_email_domains:
                return email
            tags.add("PII:EMAIL")
            return f"redacted_{_redacted_tag(email)}@redacted.invalid"

        out = _NIK_RE.sub(_mask_nik, out)
        out = _PHONE_ID_RE.sub(_mask_phone, out)
        out = _EMAIL_RE.sub(_mask_email, out)

    return out, sorted(tags)


def has_unredacted_secret(text: str) -> bool:
    """Detect whether raw credentials or unredacted secrets remain in text."""
    if not text:
        return False
    if _RAW_SECRET_CHECK_RE.search(text):
        return True
    if _CONN_STR_RE.search(text):
        for m in _CONN_STR_RE.finditer(text):
            if not m.group(2).startswith("REDACTED_SHA256:"):
                return True
    return False


def redact_image_regions(
    image_path: Path,
    boxes: list[tuple[int, int, int, int]],
    output_path: Path | None = None,
    mode: str = "mask",
) -> Path:
    """Mask or blur rectangular regions (x1, y1, x2, y2) in an image to hide sensitive pixels."""
    target = output_path or image_path
    with Image.open(image_path) as img:
        img = img.convert("RGB")
        if mode == "blur":
            for box in boxes:
                crop = img.crop(box).filter(ImageFilter.GaussianBlur(radius=12))
                img.paste(crop, box)
        else:
            draw = ImageDraw.Draw(img)
            for box in boxes:
                draw.rectangle(box, fill=(20, 20, 20))
        target.parent.mkdir(parents=True, exist_ok=True)
        img.save(target, format="JPEG", quality=85)
    return target
