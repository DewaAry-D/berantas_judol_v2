"""Hardened passive HTTP client, eTLD+1 normalizer, ISP block/captcha detector, and Range probe."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx
import tldextract

from src.config import get_settings, load_stoplist

_BINARY_SKIP_CONTENT_TYPES = (
    "application/zip",
    "application/x-zip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-rar",
    "application/x-7z-compressed",
    "video/",
    "audio/",
)

_TLD_EXTRACTOR: tldextract.TLDExtract | None = None


def _get_extractor() -> tldextract.TLDExtract:
    global _TLD_EXTRACTOR
    if _TLD_EXTRACTOR is None:
        settings = get_settings()
        cache_dir = settings.tldextract_cache_path
        cache_dir.mkdir(parents=True, exist_ok=True)
        _TLD_EXTRACTOR = tldextract.TLDExtract(
            cache_dir=str(cache_dir),
            suffix_list_urls=(),
        )
    return _TLD_EXTRACTOR


def extract_etld_plus_one(url_or_host: str) -> str:
    """Normalize a URL or hostname to lowercase eTLD+1 (without www, port, or path)."""
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        candidate = f"http://{raw}"
    else:
        candidate = raw
    parsed = urlparse(candidate)
    host = (parsed.hostname or raw.split("/")[0].split(":")[0]).strip().lower()
    if host.startswith("www."):
        host = host[4:]

    ext = _get_extractor()(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return host


def detect_block_or_captcha(
    status: int,
    title: str,
    body: str,
    final_url: str,
) -> str | None:
    """Detect ISP Indonesia sinkhole/Komdigi block pages or anti-bot captcha challenges."""
    stoplist = load_stoplist()
    markers: list[str] = stoplist.get("block_or_captcha_markers", [])

    haystack = f"{final_url}\n{title}\n{body[:12000]}".lower()
    url_lower = (final_url or "").lower()

    for isp_kw in ("internetpositif", "internet positif", "trustpositif", "mercusuar", "aduankonten"):
        if isp_kw in url_lower or isp_kw in haystack:
            return f"ISP_BLOCK:{isp_kw}"

    for marker in markers:
        m_low = marker.lower()
        if m_low in haystack:
            if status in (403, 429, 503) or m_low in (
                "just a moment",
                "attention required",
                "cf-browser-verification",
                "hcaptcha.com",
                "recaptcha",
                "access denied",
            ):
                return f"CAPTCHA_OR_BLOCK:{marker}"

    return None


@dataclass(slots=True)
class ProbeResult:
    """Result of a size-capped passive HTTP probe."""

    url: str
    final_url: str
    status_code: int
    content_type: str
    content_length: int | None
    raw_bytes: bytes
    text_preview: str
    response_sha256: str
    truncated: bool
    head_only: bool
    block_reason: str | None
    vantage_point: str
    user_agent: str
    redirect_chain: list[str] = field(default_factory=list)
    error: str | None = None


def build_async_client(
    *,
    user_agent: str | None = None,
    proxy_url: str | None = None,
    timeout_seconds: float | None = None,
) -> httpx.AsyncClient:
    """Build hardened httpx AsyncClient respecting proxy, UA, and timeouts."""
    settings = get_settings()
    ua = user_agent or settings.DEFAULT_USER_AGENT
    timeout = timeout_seconds or settings.HTTP_TIMEOUT_SECONDS
    proxy = proxy_url or settings.HTTPS_PROXY or settings.HTTP_PROXY or None

    return httpx.AsyncClient(
        headers={"User-Agent": ua, "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7"},
        proxy=proxy,
        timeout=httpx.Timeout(timeout),
        follow_redirects=True,
        verify=False,
        max_redirects=6,
    )


async def safe_probe_range(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int | None = None,
    vantage_point: str | None = None,
) -> ProbeResult:
    """Probe URL safely via HEAD + Range streaming GET with hard client-side byte cap."""
    settings = get_settings()
    cap = max_bytes or settings.MAX_PROBE_BYTES
    vp = vantage_point or settings.VANTAGE_POINT_LABEL
    ua = str(client.headers.get("User-Agent", settings.DEFAULT_USER_AGENT))

    content_length: int | None = None
    head_ct = ""

    # 1. Pre-flight HEAD untuk cek ukuran dan content-type sebelum GET
    try:
        head_resp = await client.head(url)
        head_ct = (head_resp.headers.get("content-type") or "").lower()
        cl_raw = head_resp.headers.get("content-length")
        if cl_raw and cl_raw.isdigit():
            content_length = int(cl_raw)

        if content_length is not None and content_length > 10_000_000:
            if any(bt in head_ct for bt in _BINARY_SKIP_CONTENT_TYPES):
                return ProbeResult(
                    url=url,
                    final_url=str(head_resp.url),
                    status_code=head_resp.status_code,
                    content_type=head_ct,
                    content_length=content_length,
                    raw_bytes=b"",
                    text_preview="",
                    response_sha256=hashlib.sha256(b"").hexdigest(),
                    truncated=True,
                    head_only=True,
                    block_reason=None,
                    vantage_point=vp,
                    user_agent=ua,
                    redirect_chain=[str(r.url) for r in head_resp.history],
                )
    except httpx.HTTPError:
        # Beberapa server menolak HEAD (405/reset), lanjut ke Range GET berbatas keras
        pass

    # 2. Streaming GET dengan header Range + hard cap byte di client
    collected = bytearray()
    truncated = False
    try:
        async with client.stream("GET", url, headers={"Range": f"bytes=0-{cap - 1}"}) as resp:
            resp_ct = (resp.headers.get("content-type") or head_ct).lower()
            if content_length is None:
                cl_raw = resp.headers.get("content-length")
                if cl_raw and cl_raw.isdigit():
                    content_length = int(cl_raw)

            async for chunk in resp.aiter_bytes():
                remaining = cap - len(collected)
                if remaining <= 0:
                    truncated = True
                    break
                if len(chunk) > remaining:
                    collected.extend(chunk[:remaining])
                    truncated = True
                    break
                collected.extend(chunk)
                if len(collected) >= cap:
                    truncated = True
                    break

            await resp.aclose()

            raw_bytes = bytes(collected)
            text_preview = raw_bytes.decode("utf-8", errors="replace")
            final_url = str(resp.url)
            block_reason = detect_block_or_captcha(resp.status_code, "", text_preview, final_url)

            return ProbeResult(
                url=url,
                final_url=final_url,
                status_code=resp.status_code,
                content_type=resp_ct,
                content_length=content_length,
                raw_bytes=raw_bytes,
                text_preview=text_preview,
                response_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                truncated=truncated,
                head_only=False,
                block_reason=block_reason,
                vantage_point=vp,
                user_agent=ua,
                redirect_chain=[str(r.url) for r in resp.history],
            )
    except httpx.HTTPError as exc:
        return ProbeResult(
            url=url,
            final_url=url,
            status_code=0,
            content_type=head_ct,
            content_length=content_length,
            raw_bytes=b"",
            text_preview="",
            response_sha256=hashlib.sha256(b"").hexdigest(),
            truncated=False,
            head_only=False,
            block_reason=None,
            vantage_point=vp,
            user_agent=ua,
            error=str(exc),
        )
