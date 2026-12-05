"""Async urlscan.io client with search-before-submit, unlisted visibility, and daily quota guard."""

from __future__ import annotations

import asyncio
import json
from datetime import date
from pathlib import Path
from typing import Any

import httpx

from src.config import ROOT_DIR, get_settings


class UrlscanClient:
    """Manages search, unlisted scan submission, async polling, and daily quota tracking."""

    BASE_URL = "https://urlscan.io/api/v1"

    def __init__(
        self,
        api_key: str | None = None,
        visibility: str | None = None,
        max_daily: int | None = None,
        quota_file: Path | None = None,
    ) -> None:
        settings = get_settings()
        self.api_key = api_key if api_key is not None else settings.URLSCAN_API_KEY
        self.visibility = visibility or settings.URLSCAN_VISIBILITY
        self.max_daily = max_daily if max_daily is not None else settings.URLSCAN_MAX_DAILY
        self.quota_file = quota_file or (ROOT_DIR / ".cache" / "urlscan_quota.json")

    def _load_daily_count(self) -> int:
        today = date.today().isoformat()
        if not self.quota_file.exists():
            return 0
        try:
            data = json.loads(self.quota_file.read_text(encoding="utf-8"))
            if data.get("date") == today:
                return int(data.get("count", 0))
        except Exception:
            pass
        return 0

    def _increment_daily_count(self) -> int:
        today = date.today().isoformat()
        count = self._load_daily_count() + 1
        self.quota_file.parent.mkdir(parents=True, exist_ok=True)
        self.quota_file.write_text(
            json.dumps({"date": today, "count": count}),
            encoding="utf-8",
        )
        return count

    async def search_existing(self, client: httpx.AsyncClient, domain: str) -> dict[str, Any] | None:
        """Search existing urlscan.io results for `domain` before consuming submission quota."""
        try:
            resp = await client.get(
                f"{self.BASE_URL}/search/",
                params={"q": f"domain:{domain}", "size": 5},
                timeout=12.0,
            )
            if resp.status_code != 200:
                return None
            results = resp.json().get("results", [])
            if not results:
                return None
            top = results[0]
            task = top.get("task", {})
            return {
                "status": "CACHED_SEARCH",
                "uuid": task.get("uuid") or top.get("_id"),
                "permalink": top.get("result") or f"https://urlscan.io/result/{task.get('uuid')}/",
                "time": task.get("time"),
                "visibility": task.get("visibility"),
            }
        except Exception:
            return None

    async def scan_and_poll(
        self,
        domain: str,
        *,
        poll_timeout_s: float = 45.0,
        poll_interval_s: float = 3.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> dict[str, Any]:
        """Search existing scan first; submit unlisted scan if needed and poll until ready or timeout."""
        async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
            existing = await self.search_existing(client, domain)
            if existing:
                return existing

            if not self.api_key or "your_urlscan" in self.api_key:
                return {"status": "SKIPPED_NO_API_KEY", "domain": domain, "permalink": None}

            used = self._load_daily_count()
            if used >= self.max_daily:
                return {
                    "status": "SKIPPED_QUOTA_EXCEEDED",
                    "domain": domain,
                    "daily_used": used,
                    "permalink": None,
                }

            try:
                sub_resp = await client.post(
                    f"{self.BASE_URL}/scan/",
                    headers={"API-Key": self.api_key, "Content-Type": "application/json"},
                    json={"url": f"https://{domain}/", "visibility": self.visibility},
                )
                if sub_resp.status_code not in (200, 201):
                    return {
                        "status": f"SUBMIT_ERROR_{sub_resp.status_code}",
                        "domain": domain,
                        "permalink": None,
                        "detail": sub_resp.text[:300],
                    }
                self._increment_daily_count()
                sub_data = sub_resp.json()
                uuid = sub_data.get("uuid")
                permalink = sub_data.get("result") or f"https://urlscan.io/result/{uuid}/"
            except Exception as exc:
                return {"status": "SUBMIT_EXCEPTION", "domain": domain, "permalink": None, "error": str(exc)}

            # Poll result asynchronously up to poll_timeout_s
            deadline = asyncio.get_running_loop().time() + poll_timeout_s
            while asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(poll_interval_s)
                try:
                    res_resp = await client.get(f"{self.BASE_URL}/result/{uuid}/")
                    if res_resp.status_code == 200:
                        data = res_resp.json()
                        page = data.get("page", {})
                        return {
                            "status": "COMPLETED",
                            "uuid": uuid,
                            "permalink": permalink,
                            "visibility": self.visibility,
                            "ip": page.get("ip"),
                            "asn": page.get("asn"),
                            "asnname": page.get("asnname"),
                            "country": page.get("country"),
                        }
                except Exception:
                    pass

            return {
                "status": "PENDING_ASYNC",
                "uuid": uuid,
                "permalink": permalink,
                "visibility": self.visibility,
            }
