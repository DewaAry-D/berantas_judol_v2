"""Stage 2 tests: GlobalTokenBucket rate limiter, urlscan client, and Exact-Match/Proximity Verifier."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from src.utils.rate_limiter import GlobalTokenBucket, call_with_rate_limit
from src.utils.urlscan_client import UrlscanClient
from src.utils.verifier import (
    build_verification_corpus,
    digits_only,
    normalize_for_match,
    verify_claim_items,
    verify_narrative_grounding,
    verify_payment_pair,
)


@pytest.mark.asyncio
async def test_global_token_bucket_enforces_spacing_and_retry_reacquire() -> None:
    bucket_24 = GlobalTokenBucket(rpm=24)
    assert bucket_24.min_interval == pytest.approx(2.5)

    # Gunakan RPM tinggi (300 -> interval 0.2s) agar unit test cepat tapi tetap menguji serialisasi paralel
    fast_bucket = GlobalTokenBucket(rpm=300)

    async def worker() -> float:
        return await fast_bucket.acquire()

    times = await asyncio.gather(*(worker() for _ in range(5)))
    sorted_t = sorted(times)
    deltas = [sorted_t[i] - sorted_t[i - 1] for i in range(1, len(sorted_t))]
    assert all(d >= 0.18 for d in deltas), f"Interval antar token terlalu cepat: {deltas}"

    # Uji retry 429 wajib re-acquire token lagi
    attempts = {"n": 0}

    async def flaky_call() -> str:
        attempts["n"] += 1
        if attempts["n"] == 1:
            req = httpx.Request("POST", "https://api.netra.sh/v1/chat/completions")
            resp = httpx.Response(429, headers={"Retry-After": "0.05"}, request=req)
            raise httpx.HTTPStatusError("rate limited", request=req, response=resp)
        return "ok"

    before_count = len(fast_bucket.acquire_timestamps)
    res = await call_with_rate_limit(fast_bucket, flaky_call, max_retries=2, base_backoff=0.05)
    assert res == "ok"
    assert attempts["n"] == 2
    assert len(fast_bucket.acquire_timestamps) == before_count + 2


def test_verifier_normalization_and_proximity_check() -> None:
    far_gap = "x" * 1050
    dom_html = (
        f"<div>Bank BCA</div>{far_gap}<div>Rekening: 123-456-7890</div>"
        "<div>DANA &amp; OVO: 0812 9999 8888</div>"
    )
    xhr = [{"provider": "Mandiri", "account_no": "1330099887766", "holder": "PT CONTOH"}]
    corpus = build_verification_corpus(
        raw_http="Slot Gacor Terpercaya Link Alternatif mirror.example",
        rendered_dom=dom_html,
        xhr_json_list=xhr,
    )

    assert normalize_for_match("DANA &amp; OVO") == "dana & ovo"
    assert digits_only("123-456-7890") == "1234567890"

    # BCA dan 1234567890 terpaut > 1000 karakter -> HARUS GAGAL
    assert verify_payment_pair(corpus, "BCA", "1234567890") is False
    # DANA dan 081299998888 berdekatan -> HARUS LULUS
    assert verify_payment_pair(corpus, "DANA", "0812-9999-8888") is True
    # Mandiri dan 1330099887766 dalam 1 JSON XHR object -> HARUS LULUS
    assert verify_payment_pair(corpus, "Mandiri", "1330099887766") is True


def test_verifier_rejects_hallucinated_items_and_narrative() -> None:
    corpus = build_verification_corpus(
        raw_http="Selamat datang di judol123.com Bank BRI 009988776655",
        rendered_dom="",
        xhr_json_list=[],
    )
    items = [
        {
            "item_code": "PAY_BANK",
            "claim_class": "AUTO",
            "provider": "BRI",
            "account_number": "009988776655",
            "evidence_excerpt": "BRI 009988776655",
        },
        {
            "item_code": "PAY_BANK",
            "claim_class": "AUTO",
            "provider": "BCA",
            "account_number": "9999999999",  # Halusinasi AI!
            "evidence_excerpt": "BCA 9999999999",
        },
    ]
    res = verify_claim_items(
        items,
        corpus,
        ai_narrative="Situs judol123.com memakai rekening 009988776655 dan 888877776666.",
    )
    assert len(res["verified_items"]) == 1
    assert len(res["dropped_items"]) == 1
    assert res["dropped_items"][0]["account_number"] == "9999999999"
    assert res["narrative_grounded"] is False
    assert "NUMBER:888877776666" in res["ungrounded_entities"]

    ok_grounded, ungrounded = verify_narrative_grounding(
        "Situs judol123.com memakai rekening BRI 009988776655.",
        corpus,
    )
    assert ok_grounded is True and ungrounded == []


@pytest.mark.asyncio
async def test_urlscan_search_before_submit_and_unlisted(tmp_path) -> None:
    quota_file = tmp_path / "quota.json"

    def handler(request: httpx.Request) -> httpx.Response:
        if "/api/v1/search/" in str(request.url):
            return httpx.Response(200, json={"results": []})
        if "/api/v1/scan/" in str(request.url):
            assert b'"visibility": "unlisted"' in request.content or b'"visibility":"unlisted"' in request.content
            return httpx.Response(200, json={"uuid": "abc-123", "result": "https://urlscan.io/result/abc-123/"})
        if "/api/v1/result/abc-123/" in str(request.url):
            return httpx.Response(404)
        return httpx.Response(500)

    client = UrlscanClient(
        api_key="test-key",
        visibility="unlisted",
        max_daily=5,
        quota_file=quota_file,
    )
    res = await client.scan_and_poll(
        "contohjudol.com",
        poll_timeout_s=0.15,
        poll_interval_s=0.05,
        transport=httpx.MockTransport(handler),
    )
    assert res["status"] == "PENDING_ASYNC"
    assert res["permalink"] == "https://urlscan.io/result/abc-123/"


def test_r2_storage_upload_and_presign_mock(tmp_path) -> None:
    from src.utils.r2_storage import generate_presigned_zip_url, upload_cluster_artifacts

    raw_dir = tmp_path / "raw"
    raw_dir.mkdir(parents=True)
    (raw_dir / "ss_01_home.jpg").write_bytes(b"jpg-bytes")
    (tmp_path / "dossier.pdf").write_bytes(b"%PDF-1.4")
    (tmp_path / "claims.json").write_text("{}", encoding="utf-8")
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / "ai_cache.json").write_text("{}", encoding="utf-8")

    uploaded: list[tuple[str, str, dict]] = []

    class FakeS3:
        def upload_file(self, filename, bucket, key, ExtraArgs=None):
            uploaded.append((bucket, key, ExtraArgs or {}))

        def generate_presigned_url(self, ClientMethod, Params=None, ExpiresIn=900):
            return f"https://r2.private.example/{Params['Key']}?exp={ExpiresIn}"

    fake = FakeS3()
    res = upload_cluster_artifacts("contohjudol.com", tmp_path, s3_client=fake)
    assert res["r2_pdf_key"] == "hackathon-303/contohjudol.com/dossier.pdf"
    keys = [k for _, k, _ in uploaded]
    assert "hackathon-303/contohjudol.com/raw/ss_01_home.jpg" in keys
    assert "hackathon-303/contohjudol.com/claims.json" in keys
    assert not any("cache/" in k for k in keys)

    url = generate_presigned_zip_url(res["r2_pdf_key"], expires_in=600, s3_client=fake)
    assert "exp=600" in url


@pytest.mark.asyncio
async def test_osint_tools_curl_and_dns_fallback(monkeypatch) -> None:
    from src.utils import osint_tools

    monkeypatch.setattr(osint_tools.shutil, "which", lambda name: None)
    monkeypatch.setattr(
        osint_tools,
        "_dnspython_lookup_sync",
        lambda domain, resolvers: {
            "a_records": ["1.2.3.4"],
            "ns_records": ["ns1.example.net"],
            "nxdomain": False,
            "errors": [],
        },
    )
    dns_res = await osint_tools.run_dns_lookup("contohjudol.com")
    assert dns_res["method"].startswith("dnspython@")
    assert dns_res["a_records"] == ["1.2.3.4"]
    assert dns_res["ns_records"] == ["ns1.example.net"]

    curl_res = await osint_tools.run_curl_head("https://contohjudol.com/")
    assert curl_res["method"] == "curl_unavailable"

