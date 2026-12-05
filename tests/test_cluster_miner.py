"""Stage 3 tests: cluster miner stoplist, frequency cap, Union-Find disjointness, and DEEP_* probe."""

from __future__ import annotations

import importlib

import httpx
import pytest
import respx

from src.models.cluster import DomainFingerprint
from src.utils.http_client import build_async_client

miner = importlib.import_module("src.pipeline.01_cluster_miner")


def test_whitelabel_favicon_and_cloudflare_ns_not_clustered() -> None:
    # 4 domain Nexus memakai favicon stoplist ("116323821") dan NS Cloudflare, tanpa sinyal unik operator
    fps = [
        DomainFingerprint(
            domain=f"nexus{i}.com",
            http_status=200,
            favicon_mmh3="116323821",
            ns_records=["ada.ns.cloudflare.com", "bob.ns.cloudflare.com"],
            tracker_ids=["G-XXXXXXXXXX"],  # placeholder di stoplist
        )
        for i in range(1, 5)
    ]
    clusters = miner.filter_signals_and_build_clusters(fps, min_domains=3, min_signal_classes=2)
    assert clusters == []


def test_qris_nmid_and_san_form_disjoint_cluster_with_deterministic_seed() -> None:
    # Klaster A: 3 domain berbagi QRIS NMID + SAN unik lintas-domain
    fps = [
        DomainFingerprint(
            domain="alfa-slot.com",
            http_status=200,
            payment_fingerprints=["QRIS:ID1020304050607"],
            san_domains=["panel.alfa-slot.com", "cdn.op-alfa.net"],
            has_open_deposit=False,
        ),
        DomainFingerprint(
            domain="beta-slot.com",
            http_status=200,
            payment_fingerprints=["QRIS:ID1020304050607"],
            san_domains=["cdn.op-alfa.net"],
            has_open_deposit=True,
            has_link_alt=True,
        ),
        DomainFingerprint(
            domain="gamma-slot.com",
            http_status=200,
            payment_fingerprints=["QRIS:ID1020304050607"],
            san_domains=["cdn.op-alfa.net"],
            has_open_deposit=False,
        ),
        # Klaster B: 3 domain berbagi tracker + IP sendiri
        DomainFingerprint(
            domain="delta-win.net",
            http_status=200,
            tracker_ids=["G-OPDELTA99"],
            ip_address="203.0.113.55",
        ),
        DomainFingerprint(
            domain="eps-win.net",
            http_status=200,
            tracker_ids=["G-OPDELTA99"],
            ip_address="203.0.113.55",
            has_open_deposit=True,
        ),
        DomainFingerprint(
            domain="zeta-win.net",
            http_status=200,
            tracker_ids=["G-OPDELTA99"],
            ip_address="203.0.113.55",
        ),
    ]

    clusters = miner.filter_signals_and_build_clusters(fps, min_domains=3, min_signal_classes=2)
    assert len(clusters) == 2

    # Disjointness check: tidak boleh ada 1 domain di 2 klaster
    all_assigned = [d.domain for c in clusters for d in c.domains]
    assert len(all_assigned) == len(set(all_assigned)) == 6

    klaster_a = next(c for c in clusters if "beta-slot.com" in [d.domain for d in c.domains])
    assert klaster_a.seed_domain == "beta-slot.com"  # menang karena has_open_deposit + has_link_alt
    assert set(klaster_a.signal_classes) >= {"payment", "certificate_san"}


def test_dynamic_frequency_cap_filters_overcommon_signal() -> None:
    # 10 domain semua memakai tracker sama -> rasio 1.0 > 0.15 -> diabaikan
    fps = [
        DomainFingerprint(
            domain=f"dom{i}.com",
            http_status=200,
            tracker_ids=["G-COMMONKIT123"],
            ip_address="198.51.100.10",
        )
        for i in range(10)
    ]
    clusters = miner.filter_signals_and_build_clusters(
        fps,
        min_domains=3,
        min_signal_classes=2,
        max_freq_ratio=0.15,
    )
    assert clusters == []


def test_signal_extractors() -> None:
    html = """
    <html>
      <script async src="https://cdn.contoh.com/assets/app.js"></script>
      <script>
        gtag('config', 'G-ABC123XYZ');
        fbq('init', '123456789012345');
      </script>
      <a href="https://mirror-contoh.net/daftar">Link Alternatif Resmi</a>
      <div>Deposit BCA 1234-5678-90 atau DANA 081234567890 NMID ID1020304050607</div>
    </html>
    """
    trackers = miner.extract_trackers(html)
    assert "G-ABC123XYZ" in trackers
    assert "fbq:123456789012345" in trackers

    payments = miner.extract_payment_signals(html)
    assert "BANK:BCA:1234567890" in payments
    assert "EWALLET:DANA:081234567890" in payments
    assert "QRIS:ID1020304050607" in payments

    mirrors = miner.extract_mirror_links(html, "contoh.com")
    assert mirrors == ["mirror-contoh.net"]

    scripts = miner.extract_script_urls(html, "https://contoh.com/")
    assert scripts == ["https://cdn.contoh.com/assets/app.js"]


@pytest.mark.asyncio
async def test_probe_seed_exposures_redacts_env_and_detects_sourcemap() -> None:
    seed_fp = DomainFingerprint(
        domain="contoh.example",
        http_status=200,
        sourcemap_urls=["https://contoh.example/app.js"],
    )

    with respx.mock(assert_all_called=False) as router:
        router.head("https://contoh.example/.env").mock(
            return_value=httpx.Response(200, headers={"content-type": "text/plain"})
        )
        router.get("https://contoh.example/.env").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                text="APP_NAME=Slot\nAPP_KEY=base64:rahasia123\nDB_PASSWORD=topsecret\n",
            )
        )
        router.head("https://contoh.example/app.js").mock(
            return_value=httpx.Response(200, headers={"content-type": "application/javascript"})
        )
        router.get("https://contoh.example/app.js").mock(
            return_value=httpx.Response(200, text="console.log(1);\n//# sourceMappingURL=app.js.map")
        )
        router.head("https://contoh.example/app.js.map").mock(
            return_value=httpx.Response(200, headers={"content-type": "application/json"})
        )
        router.get("https://contoh.example/app.js.map").mock(
            return_value=httpx.Response(
                200,
                headers={"content-type": "application/json"},
                text='{"version":3,"sources":["index.js"],"mappings":"AAAA"}',
            )
        )
        router.route().mock(return_value=httpx.Response(404, text="Not Found"))

        async with build_async_client() as client:
            exposures = await miner.probe_seed_exposures(client, seed_fp)

    assert "DEEP_ENV" in exposures
    assert "rahasia123" not in exposures["DEEP_ENV"]["redacted_excerpt"]
    assert "REDACTED_SHA256:" in exposures["DEEP_ENV"]["redacted_excerpt"]
    assert "DEEP_SOURCEMAP" in exposures
