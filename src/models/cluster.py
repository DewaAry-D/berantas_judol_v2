"""Pydantic models for operator clusters and domain fingerprints."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


def validate_clean_domain(value: str) -> str:
    """Enforce lowercase eTLD+1 domain without scheme, www., port, or path."""
    if not isinstance(value, str):
        raise ValueError("Domain wajib berupa string.")
    raw = value.strip()
    if not raw:
        raise ValueError("Domain tidak boleh kosong.")
    if raw != raw.lower():
        raise ValueError(f"Domain wajib huruf kecil (lowercase): {value!r}")
    if "://" in raw or "/" in raw or ":" in raw or "?" in raw or "#" in raw:
        raise ValueError(f"Domain tidak boleh mengandung scheme, path, query, atau port: {value!r}")
    if raw.startswith("www."):
        raise ValueError(f"Domain tidak boleh diawali 'www.': {value!r}")
    if "." not in raw or " " in raw:
        raise ValueError(f"Format domain tidak valid: {value!r}")
    return raw


class DomainFingerprint(BaseModel):
    """Technical and payment signals extracted passively from a single eTLD+1 domain."""

    domain: str
    source_url_id: int | None = None
    http_status: int | None = None
    ai_confidence: float | None = None
    favicon_mmh3: str | None = None
    tracker_ids: list[str] = Field(default_factory=list)
    san_domains: list[str] = Field(default_factory=list)
    payment_fingerprints: list[str] = Field(default_factory=list)
    ns_records: list[str] = Field(default_factory=list)
    ip_address: str | None = None
    asn: str | None = None
    mirror_links: list[str] = Field(default_factory=list)
    sourcemap_urls: list[str] = Field(default_factory=list)
    has_open_deposit: bool = False
    has_link_alt: bool = False

    @field_validator("domain")
    @classmethod
    def _check_domain(cls, v: str) -> str:
        return validate_clean_domain(v)


class ClusterCandidate(BaseModel):
    """Operator cluster formed from >= 2 independent signal classes and >= 1 unique signal."""

    seed_domain: str
    tier: Literal["FLAGSHIP", "FACTORY"] = "FACTORY"
    domains: list[DomainFingerprint] = Field(default_factory=list)
    signal_classes: list[str] = Field(default_factory=list)
    unique_signals: list[str] = Field(default_factory=list)
    passive_exposures: dict[str, Any] = Field(default_factory=dict)
    estimated_score: float = Field(default=0.0, ge=0.0)
    status: str = "DISCOVERED"

    @field_validator("seed_domain")
    @classmethod
    def _check_seed_domain(cls, v: str) -> str:
        return validate_clean_domain(v)
