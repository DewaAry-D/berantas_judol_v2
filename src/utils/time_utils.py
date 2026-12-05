"""Standardized ISO-8601 timestamp helpers (UTC, WIB +07:00, and host timezone)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from src.config import get_settings

WIB_FIXED = timezone(timedelta(hours=7))
WITA_FIXED = timezone(timedelta(hours=8))


def _resolve_tz(name: str, fallback: tzinfo) -> tzinfo:
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        return fallback


def now_utc() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def now_utc_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with +00:00 offset."""
    return now_utc().isoformat()


def now_wib_iso() -> str:
    """Return current application timezone (default WIB +07:00) ISO-8601 string."""
    settings = get_settings()
    tz = _resolve_tz(settings.APP_TIMEZONE, WIB_FIXED)
    return datetime.now(tz).replace(microsecond=0).isoformat()


def now_host_iso() -> str:
    """Return current OS host timezone (e.g., WITA +08:00) ISO-8601 string."""
    settings = get_settings()
    tz = _resolve_tz(settings.HOST_TIMEZONE, WITA_FIXED)
    return datetime.now(tz).replace(microsecond=0).isoformat()


def get_clock_context() -> dict[str, str]:
    """Return synchronized clock snapshot across WIB, UTC, and host timezone."""
    settings = get_settings()
    utc_dt = now_utc()
    app_tz = _resolve_tz(settings.APP_TIMEZONE, WIB_FIXED)
    host_tz = _resolve_tz(settings.HOST_TIMEZONE, WITA_FIXED)
    return {
        "wib": utc_dt.astimezone(app_tz).isoformat(),
        "utc": utc_dt.isoformat(),
        "host_tz": settings.HOST_TIMEZONE,
        "host_local": utc_dt.astimezone(host_tz).isoformat(),
    }


def is_within_max_age(found_at: datetime, max_hours: int) -> bool:
    """Check whether `found_at` is not older than `max_hours` relative to UTC now."""
    if found_at.tzinfo is None:
        raise ValueError("found_at harus memiliki timezone offset.")
    age = now_utc() - found_at.astimezone(timezone.utc)
    return timedelta(0) <= age <= timedelta(hours=max_hours)
