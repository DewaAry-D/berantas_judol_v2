"""Strongly-typed application settings and JSON config loaders."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT_DIR / "config"
SQL_DIR = ROOT_DIR / "sql"
TEMPLATES_DIR = ROOT_DIR / "templates"


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=str(ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # 1. Neon PostgreSQL
    DATABASE_URL: str = Field(default="")
    DATABASE_DIRECT_URL: str = Field(default="")

    # 2. DeepSeek Uncensored via Netra API
    NETRA_API_KEY: str = Field(default="")
    NETRA_BASE_URL: str = Field(default="https://api.netraruntime.com/v1")
    NETRA_MODEL: str = Field(default="deepseek/deepseek-v4.1-flash:uncensored")
    NETRA_MAX_RPM: int = Field(default=24, ge=1, le=25)
    AI_CACHE_ENABLED: bool = Field(default=True)
    AI_FALLBACK_DETERMINISTIC: bool = Field(default=True)

    # 3. Cloudflare R2 (Private)
    R2_ACCOUNT_ID: str = Field(default="")
    R2_ACCESS_KEY_ID: str = Field(default="")
    R2_SECRET_ACCESS_KEY: str = Field(default="")
    R2_BUCKET: str = Field(default="hackathon-303-private")
    R2_PREFIX: str = Field(default="hackathon-303")

    # 4. OSINT & urlscan.io
    URLSCAN_API_KEY: str = Field(default="")
    URLSCAN_VISIBILITY: str = Field(default="unlisted")
    URLSCAN_MAX_DAILY: int = Field(default=50, ge=0)
    DNS_RESOLVERS: str = Field(default="1.1.1.1,8.8.8.8")
    CURL_BIN: str = Field(default="curl.exe")
    DIG_BIN: str = Field(default="dig")
    WHOIS_BIN: str = Field(default="whois")

    # 5. HTTP Client, Proxy & Vantage Point
    HTTP_PROXY: str = Field(default="")
    HTTPS_PROXY: str = Field(default="")
    VANTAGE_POINT_LABEL: str = Field(default="ID-Residential-Direct")
    DEFAULT_USER_AGENT: str = Field(
        default=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        )
    )
    VERIFIER_USER_AGENT: str = Field(
        default="Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
    )
    MAX_PROBE_BYTES: int = Field(default=4096, ge=512, le=16384)
    MAX_HTML_BYTES: int = Field(default=2097152, ge=65536)
    HTTP_TIMEOUT_SECONDS: float = Field(default=15.0, ge=1.0, le=120.0)
    TLDEXTRACT_CACHE_DIR: str = Field(default=".cache/tldextract")

    # 6. Screenshot & Timezone
    APP_TIMEZONE: str = Field(default="Asia/Jakarta")
    HOST_TIMEZONE: str = Field(default="Asia/Makassar")
    SCREENSHOT_STRIP_BANNER: bool = Field(default=True)
    SCREENSHOT_JPEG_QUALITY: int = Field(default=82, ge=50, le=95)
    FLAGSHIP_CHROME_PROFILE_DIR: str = Field(default=".cache/flagship_profile")

    # 9. Identitas Tim
    TEAM_NAME: str = Field(default="TIM_HACKATHON_303")
    TEAM_CONTACT_EMAIL: str = Field(default="ketua@example.com")

    # 7. Clustering, PDF Validator & Submission Guards
    MIN_CLUSTER_DOMAINS: int = Field(default=3, ge=2)
    MAX_SIGNAL_FREQ_RATIO: float = Field(default=0.15, gt=0.0, le=1.0)
    SUBMIT_COOLDOWN_SECONDS: int = Field(default=300, ge=300)
    MAX_UPDATES_PER_SUBMISSION: int = Field(default=5, ge=1, le=5)
    MAX_EVIDENCE_AGE_HOURS: int = Field(default=24, ge=1, le=48)
    MAX_PDF_MB: int = Field(default=25, ge=1, le=25)
    EXPECTED_PDF_PAGES: int = Field(default=10)

    # 8. Web Localhost QA & Storage
    QA_HOST: str = Field(default="127.0.0.1")
    QA_PORT: int = Field(default=8000, ge=1024, le=65535)
    EVIDENCE_LOCAL_DIR: str = Field(default="evidence")
    LOG_LEVEL: str = Field(default="INFO")

    @field_validator("NETRA_BASE_URL")
    @classmethod
    def _validate_netra_base_url(cls, value: str) -> str:
        norm = value.strip().rstrip("/")
        low = norm.lower()
        if "api.netraruntime.com" not in low and "api.netra.sh" not in low:
            raise ValueError(
                "NETRA_BASE_URL wajib endpoint resmi Netra "
                f"(https://api.netraruntime.com/v1 atau https://api.netra.sh/v1), bukan {value!r}."
            )
        return norm

    @field_validator("NETRA_MODEL")
    @classmethod
    def _validate_netra_model(cls, value: str) -> str:
        norm = value.strip()
        if norm != "deepseek/deepseek-v4.1-flash:uncensored":
            raise ValueError(
                f"NETRA_MODEL wajib 'deepseek/deepseek-v4.1-flash:uncensored' sesuai Handbook v1.0, bukan {value!r}."
            )
        return norm

    @field_validator("EXPECTED_PDF_PAGES")
    @classmethod
    def _validate_pdf_pages(cls, value: int) -> int:
        if value != 10:
            raise ValueError("EXPECTED_PDF_PAGES harus tepat 10 sesuai template Lampiran D.")
        return value

    @field_validator("URLSCAN_VISIBILITY")
    @classmethod
    def _validate_urlscan_visibility(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"unlisted", "private"}:
            raise ValueError("URLSCAN_VISIBILITY wajib 'unlisted' atau 'private' demi anti-bocor.")
        return normalized

    @property
    def dns_resolver_list(self) -> list[str]:
        return [r.strip() for r in self.DNS_RESOLVERS.split(",") if r.strip()]

    @property
    def evidence_dir(self) -> Path:
        p = Path(self.EVIDENCE_LOCAL_DIR)
        return p if p.is_absolute() else ROOT_DIR / p

    @property
    def tldextract_cache_path(self) -> Path:
        p = Path(self.TLDEXTRACT_CACHE_DIR)
        return p if p.is_absolute() else ROOT_DIR / p

    @property
    def flagship_profile_path(self) -> Path:
        p = Path(self.FLAGSHIP_CHROME_PROFILE_DIR)
        return p if p.is_absolute() else ROOT_DIR / p


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()


@lru_cache(maxsize=1)
def load_item_catalog() -> dict[str, dict[str, Any]]:
    """Load item_catalog.json mapping item_code -> metadata."""
    data = json.loads((CONFIG_DIR / "item_catalog.json").read_text(encoding="utf-8"))
    return data["items"]


@lru_cache(maxsize=1)
def load_stoplist() -> dict[str, Any]:
    """Load stoplist.json for cluster filtering and block/captcha detection."""
    return json.loads((CONFIG_DIR / "stoplist.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def load_scoring_rules() -> dict[str, Any]:
    """Load scoring_rules.json for cap, cooldown, and multiplier rules."""
    return json.loads((CONFIG_DIR / "scoring_rules.json").read_text(encoding="utf-8"))
