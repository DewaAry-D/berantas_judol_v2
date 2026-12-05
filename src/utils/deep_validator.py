"""Deterministic (non-LLM) validators for passive DEEP_* findings with anti-soft-404 checks."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from src.utils.redactor import redact_text

_SOFT_404_MARKERS = (
    "404 not found",
    "page not found",
    "halaman tidak ditemukan",
    "cannot get /",
    "file not found",
    "the requested url was not found",
    "error 404",
)

_ENV_LINE_RE = re.compile(r"(?m)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})\s*=\s*.*$")
_LOG_LINE_RE = re.compile(
    r"\[\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}[^\]]*\]\s+[A-Za-z0-9_.-]+\.(?:ERROR|CRITICAL|ALERT|EMERGENCY|WARNING|INFO):"
)
_SQL_DUMP_RE = re.compile(
    r"(?im)(?:--\s*(?:MySQL|MariaDB|PostgreSQL)\s+dump|CREATE\s+TABLE\s+|INSERT\s+INTO\s+|DROP\s+TABLE\s+IF\s+EXISTS)"
)
_DIRLIST_RE = re.compile(r"(?is)<title>\s*Index of\s+/|<h1>\s*Index of\s+/|Directory listing for\s+/")
_PMA_RE = re.compile(r"(?is)(?:<title>[^<]*phpMyAdmin|name=[\"']pma_username[\"']|Adminer\s+\d+\.\d+|name=[\"']auth\[username\][\"'])")


@dataclass(slots=True)
class DeepValidationResult:
    """Outcome of deterministic passive exposure validation."""

    item_code: str
    valid: bool
    reason: str
    redacted_excerpt: str = ""
    redaction_tags: list[str] = field(default_factory=list)


def _looks_like_html_document(text: str) -> bool:
    head = text.lstrip()[:600].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<html" in head[:250]


def _is_soft_404(status_code: int, text: str) -> bool:
    if status_code in (404, 410, 400, 403, 500, 502, 503):
        return True
    sample = text[:4000].lower()
    return any(marker in sample for marker in _SOFT_404_MARKERS)


def validate_deep_finding(
    item_code: str,
    status_code: int,
    content_type: str,
    body_text: str,
    url: str = "",
) -> DeepValidationResult:
    """Validate DEEP_* exposure deterministically and redact any secret/PII immediately."""
    if status_code not in (200, 206):
        return DeepValidationResult(item_code=item_code, valid=False, reason=f"HTTP status {status_code} bukan 200/206")

    if not body_text or not body_text.strip():
        return DeepValidationResult(item_code=item_code, valid=False, reason="Respons kosong")

    ct = (content_type or "").lower()
    low_url = url.lower()

    if item_code == "DEEP_ENV":
        if _looks_like_html_document(body_text) or _is_soft_404(status_code, body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Terdeteksi HTML / soft-404 pada /.env")
        keys = _ENV_LINE_RE.findall(body_text)
        env_hints = {"APP_KEY", "APP_ENV", "APP_NAME", "DB_HOST", "DB_DATABASE", "DB_USERNAME", "DB_PASSWORD"}
        if len(keys) < 2 or not (set(keys) & env_hints or len(keys) >= 4):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Tidak memenuhi signature pasangan KEY=VALUE .env")
        redacted, tags = redact_text(body_text[:2000], redact_pii=True)
        return DeepValidationResult(item_code=item_code, valid=True, reason=f"Valid .env ({len(keys)} keys)", redacted_excerpt=redacted[:300], redaction_tags=tags)

    if item_code == "DEEP_GIT":
        if _looks_like_html_document(body_text) or _is_soft_404(status_code, body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Terdeteksi HTML / soft-404 pada /.git/*")
        if "[core]" in body_text and "repositoryformatversion" in body_text:
            redacted, tags = redact_text(body_text[:1500], redact_pii=True)
            return DeepValidationResult(item_code=item_code, valid=True, reason="Valid .git/config", redacted_excerpt=redacted[:300], redaction_tags=tags)
        if body_text.strip().startswith("ref: refs/heads/") or ("head" in low_url and re.fullmatch(r"[0-9a-f]{40}", body_text.strip())):
            return DeepValidationResult(item_code=item_code, valid=True, reason="Valid .git/HEAD", redacted_excerpt=body_text.strip()[:300])
        return DeepValidationResult(item_code=item_code, valid=False, reason="Signature .git/config atau .git/HEAD tidak cocok")

    if item_code == "DEEP_LOG":
        if _looks_like_html_document(body_text) or _is_soft_404(status_code, body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Terdeteksi HTML / soft-404 pada log")
        if not (_LOG_LINE_RE.search(body_text) or ("Stack trace:" in body_text and "#" in body_text)):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Signature stacktrace/timestamp log Laravel tidak ditemukan")
        redacted, tags = redact_text(body_text[:2000], redact_pii=True)
        return DeepValidationResult(item_code=item_code, valid=True, reason="Valid application log", redacted_excerpt=redacted[:300], redaction_tags=tags)

    if item_code == "DEEP_SQL":
        if _looks_like_html_document(body_text) or _is_soft_404(status_code, body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Terdeteksi HTML / soft-404 pada SQL dump")
        if not _SQL_DUMP_RE.search(body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Header SQL dump / DDL tidak ditemukan di 4KB pertama")
        redacted, tags = redact_text(body_text[:2000], redact_pii=True)
        return DeepValidationResult(item_code=item_code, valid=True, reason="Valid SQL dump signature", redacted_excerpt=redacted[:300], redaction_tags=tags)

    if item_code == "DEEP_DIRLIST":
        if not _DIRLIST_RE.search(body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Bukan halaman directory listing")
        redacted, tags = redact_text(body_text[:1500], redact_pii=True)
        return DeepValidationResult(item_code=item_code, valid=True, reason="Valid open directory listing", redacted_excerpt=redacted[:300], redaction_tags=tags)

    if item_code == "DEEP_SOURCEMAP":
        if _looks_like_html_document(body_text) or _is_soft_404(status_code, body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Terdeteksi HTML / soft-404 pada sourcemap")
        stripped = body_text.lstrip()
        has_v3 = stripped.startswith("{") and '"version"' in stripped[:100] and ":3" in stripped[:100]
        if not (has_v3 and '"sources"' in stripped and '"mappings"' in stripped) and "json" not in ct:
            return DeepValidationResult(item_code=item_code, valid=False, reason="Format SourceMap v3 tidak valid")
        if not (has_v3 and '"sources"' in stripped):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Kunci sources/version:3 tidak ada")
        redacted, tags = redact_text(stripped[:1000], redact_pii=True)
        return DeepValidationResult(item_code=item_code, valid=True, reason="Valid JS SourceMap v3", redacted_excerpt=redacted[:300], redaction_tags=tags)

    if item_code == "DEEP_PMA":
        if _is_soft_404(status_code, body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Terdeteksi soft-404 pada panel DB")
        if not _PMA_RE.search(body_text):
            return DeepValidationResult(item_code=item_code, valid=False, reason="Signature phpMyAdmin/Adminer tidak ditemukan")
        redacted, tags = redact_text(body_text[:1500], redact_pii=True)
        return DeepValidationResult(item_code=item_code, valid=True, reason="Valid phpMyAdmin/Adminer exposure", redacted_excerpt=redacted[:300], redaction_tags=tags)

    return DeepValidationResult(item_code=item_code, valid=False, reason=f"Kategori DEEP tidak dikenal: {item_code}")
