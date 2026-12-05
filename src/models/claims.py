"""Strict Pydantic v2 contracts for portal `claims.json` (`contoh-claims.json`) and internal `claims_detail.json`."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator, model_validator

from src.config import load_item_catalog, load_scoring_rules
from src.models.cluster import validate_clean_domain

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class PortalClaimRef(BaseModel):
    """Compact claim reference entry inside portal `claims.json`."""

    item_code: str
    evidence_page: int = Field(ge=1, le=10)
    ref_id: str | None = None

    @field_validator("item_code")
    @classmethod
    def _validate_item_code(cls, v: str) -> str:
        catalog = load_item_catalog()
        if v not in catalog:
            raise ValueError(f"item_code tidak terdaftar di config/item_catalog.json: {v!r}")
        return v

    @model_validator(mode="after")
    def _validate_ref_id(self) -> PortalClaimRef:
        spec = load_item_catalog()[self.item_code]
        if spec.get("requires_ref_id") and not (self.ref_id and self.ref_id.strip()):
            raise ValueError(f"{self.item_code} di claims.json wajib menyertakan ref_id.")
        return self


class ClaimsDocument(BaseModel):
    """Exact portal `claims.json` schema matching Playbook & `contoh-claims.json`."""

    submission_id: str = Field(min_length=3)
    team: str = Field(min_length=1)
    seed_domain: str
    category_claim: str = Field(default="judol", min_length=1)
    found_at: datetime
    claims: list[PortalClaimRef] = Field(min_length=1, max_length=40)
    cluster_claim: list[str] = Field(default_factory=list, max_length=200)
    tools_used: list[str] = Field(default_factory=lambda: ["curl", "dnspython", "playwright", "rdap", "mmh3"])
    ai_used: list[str] = Field(
        default_factory=lambda: ["deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com)"]
    )
    contact: str = Field(min_length=3)

    @field_validator("seed_domain")
    @classmethod
    def _validate_seed_domain(cls, v: str) -> str:
        return validate_clean_domain(v)

    @field_validator("found_at")
    @classmethod
    def _validate_timezone_aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.utcoffset() is None:
            raise ValueError("found_at wajib ISO-8601 dengan timezone offset eksplisit (mis. +07:00).")
        return v

    @field_validator("cluster_claim")
    @classmethod
    def _validate_cluster_claim(cls, domains: list[str]) -> list[str]:
        return [validate_clean_domain(d) for d in domains]

    @field_validator("claims")
    @classmethod
    def _validate_unique_claims(cls, items: list[PortalClaimRef]) -> list[PortalClaimRef]:
        seen: set[str] = set()
        for it in items:
            if it.item_code in seen:
                raise ValueError(f"item_code duplikat di claims.json tidak diperbolehkan: {it.item_code}")
            seen.add(it.item_code)
        return items


class ClaimItem(BaseModel):
    """Detailed internal claim entry with excerpt, repro command, SHA-256, and gate status."""

    item_code: str
    claim_class: Literal["AUTO", "SEMI", "JURI"]
    points: int = Field(ge=1, le=10)
    enabled: bool = True
    evidence_page: int = Field(ge=1, le=10)
    evidence_excerpt: str = Field(min_length=1, max_length=300)
    source_url: str = Field(min_length=1)
    repro_command: str = Field(min_length=1)
    response_sha256: str = Field(min_length=1)
    verified_by_gate: bool = False
    ref_id: str | None = None

    @field_validator("item_code")
    @classmethod
    def _validate_item_code(cls, v: str) -> str:
        catalog = load_item_catalog()
        if v not in catalog:
            raise ValueError(f"item_code tidak terdaftar di config/item_catalog.json: {v!r}")
        return v

    @field_validator("evidence_excerpt")
    @classmethod
    def _clean_excerpt(cls, v: str) -> str:
        cleaned = " ".join(v.split()).strip()
        if not cleaned:
            raise ValueError("evidence_excerpt tidak boleh kosong.")
        return cleaned[:300]

    @field_validator("response_sha256")
    @classmethod
    def _validate_sha256(cls, v: str) -> str:
        val = v.strip().lower()
        if val != "manual" and not _SHA256_RE.match(val):
            raise ValueError(
                "response_sha256 wajib 64 karakter hex SHA-256 (atau 'manual' untuk bukti tiket)."
            )
        return val

    @model_validator(mode="after")
    def _validate_against_catalog(self) -> ClaimItem:
        spec = load_item_catalog()[self.item_code]
        if self.claim_class != spec["claim_class"]:
            raise ValueError(
                f"{self.item_code} wajib claim_class={spec['claim_class']}, bukan {self.claim_class}"
            )
        if self.points != spec["points"]:
            raise ValueError(
                f"{self.item_code} wajib points={spec['points']}, bukan {self.points}"
            )
        if self.enabled and spec.get("requires_ref_id") and not (self.ref_id and self.ref_id.strip()):
            raise ValueError(f"{self.item_code} aktif wajib menyertakan ref_id tiket/aduan.")
        return self


class AiUsedMeta(BaseModel):
    """Internal AI usage metadata per Handbook v1.0."""

    provider: str = "Netra"
    base_url: str = "https://api.netraruntime.com/v1"
    model: str = "deepseek/deepseek-v4.1-flash:uncensored"
    prompt_count: int = Field(default=0, ge=0)
    zero_data_retention: bool = True
    fallback_used: bool = False


class ClaimsDetailDocument(BaseModel):
    """Full internal audit document (`claims_detail.json`) backing dossier & verifier."""

    schema_version: Literal["1.0"] = "1.0"
    submission_id: str = Field(min_length=3)
    seed_domain: str
    category_claim: str = Field(default="judol", min_length=1)
    found_at: datetime
    vantage_point: str = Field(min_length=1)
    user_agent: str = Field(min_length=1)
    ai_used: AiUsedMeta
    cluster_domains: list[str] = Field(min_length=1)
    signal_classes: list[str] = Field(min_length=1)
    estimated_points_raw: int = Field(ge=0)
    estimated_points_capped: int = Field(ge=0, le=20)
    items: list[ClaimItem] = Field(default_factory=list)

    @field_validator("seed_domain")
    @classmethod
    def _validate_seed_domain(cls, v: str) -> str:
        return validate_clean_domain(v)

    @field_validator("found_at")
    @classmethod
    def _validate_timezone_aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.utcoffset() is None:
            raise ValueError("found_at wajib ISO-8601 dengan timezone offset eksplisit (mis. +07:00).")
        return v

    @field_validator("cluster_domains")
    @classmethod
    def _validate_cluster_domains(cls, domains: list[str]) -> list[str]:
        return [validate_clean_domain(d) for d in domains]

    @model_validator(mode="after")
    def _validate_scores_and_items(self) -> ClaimsDetailDocument:
        rules = load_scoring_rules()
        cap = int(rules["cluster_cap_points"])
        raw_sum = sum(item.points for item in self.items if item.enabled)
        if self.estimated_points_raw != raw_sum:
            raise ValueError(
                f"estimated_points_raw ({self.estimated_points_raw}) harus sama dengan jumlah poin item aktif ({raw_sum})."
            )
        expected_capped = min(cap, raw_sum)
        if self.estimated_points_capped != expected_capped:
            raise ValueError(
                f"estimated_points_capped ({self.estimated_points_capped}) harus {expected_capped} (cap={cap})."
            )
        if self.seed_domain not in self.cluster_domains:
            raise ValueError("seed_domain wajib tercantum dalam cluster_domains.")
        return self

    def validate_ready_for_submission(self) -> None:
        """Enforce Handbook v1.0 rule: >= 1 active AUTO item verified by Exact-Match Gate."""
        rules = load_scoring_rules()
        min_auto = int(rules["require_min_auto_items"])
        active_auto = [
            item
            for item in self.items
            if item.enabled and item.claim_class == "AUTO" and item.verified_by_gate
        ]
        if len(active_auto) < min_auto:
            raise ValueError(
                f"Submission wajib memiliki minimal {min_auto} item AUTO aktif yang lolos verification gate."
            )

    def to_portal_claims(
        self,
        *,
        team: str,
        contact: str,
        tools_used: list[str] | None = None,
        max_cluster_claim: int = 10,
    ) -> ClaimsDocument:
        """Project full internal claims into the compact Playbook `claims.json` portal schema."""
        active = [it for it in self.items if it.enabled][:40]
        other_domains = [d for d in self.cluster_domains if d != self.seed_domain][:max_cluster_claim]
        host = urlparse(self.ai_used.base_url).netloc or "api.netraruntime.com"
        return ClaimsDocument(
            submission_id=self.submission_id,
            team=team,
            seed_domain=self.seed_domain,
            category_claim=self.category_claim,
            found_at=self.found_at,
            claims=[
                PortalClaimRef(
                    item_code=it.item_code,
                    evidence_page=it.evidence_page,
                    ref_id=it.ref_id,
                )
                for it in active
            ],
            cluster_claim=other_domains,
            tools_used=tools_used or ["curl", "dnspython", "playwright", "rdap", "mmh3"],
            ai_used=[f"{self.ai_used.model} via Netra ({host})"],
            contact=contact,
        )
