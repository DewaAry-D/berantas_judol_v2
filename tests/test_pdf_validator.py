"""Stage 2 tests: 10-page PDF validator (page count, text layer, evidence_page sync, secret leak)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from playwright.sync_api import sync_playwright

from src.models.claims import AiUsedMeta, ClaimsDetailDocument
from src.utils.pdf_validator import validate_dossier_pdf

SHA_DUMMY = hashlib.sha256(b"dummy").hexdigest()


def _render_html_to_pdf(pages_html: list[str], out_pdf: Path) -> None:
    sections = "\n".join(
        f'<section style="page-break-before: always;">{html_body}</section>'
        if idx > 0
        else f"<section>{html_body}</section>"
        for idx, html_body in enumerate(pages_html)
    )
    doc_html = f"<!DOCTYPE html><html><body>{sections}</body></html>"
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.set_content(doc_html)
        page.pdf(path=str(out_pdf), format="A4", print_background=True)
        browser.close()


def _make_claims(page_for_basic: int = 3) -> ClaimsDetailDocument:
    return ClaimsDetailDocument(
        schema_version="1.0",
        submission_id="H303-TEST-001",
        seed_domain="contohjudol.com",
        category_claim="judol",
        found_at="2026-12-05T13:00:00+07:00",
        vantage_point="ID-Residential-Direct",
        user_agent="Mozilla/5.0",
        ai_used=AiUsedMeta(),
        cluster_domains=["contohjudol.com"],
        signal_classes=["tracker", "payment"],
        estimated_points_raw=1,
        estimated_points_capped=1,
        items=[
            {
                "item_code": "EVID_BASIC",
                "claim_class": "AUTO",
                "points": 1,
                "enabled": True,
                "evidence_page": page_for_basic,
                "evidence_excerpt": "Bukti halaman utama slot gacor contohjudol.com terverifikasi.",
                "source_url": "https://contohjudol.com/",
                "repro_command": "curl.exe -sSI https://contohjudol.com/",
                "response_sha256": SHA_DUMMY,
                "verified_by_gate": True,
            }
        ],
    )


def test_pdf_validator_passes_valid_10_page_pdf(tmp_path: Path) -> None:
    pages = [
        f"<h1>Halaman {i}</h1><p>Isi dokumentasi teknis dossier halaman {i} untuk audit.</p>"
        for i in range(1, 11)
    ]
    pages[2] = (
        "<h1>Halaman 3</h1>"
        "<p>Bukti halaman utama slot gacor contohjudol.com terverifikasi. Metadata lengkap.</p>"
    )
    pdf_path = tmp_path / "valid_10.pdf"
    _render_html_to_pdf(pages, pdf_path)

    res = validate_dossier_pdf(pdf_path, _make_claims(page_for_basic=3))
    assert res.valid is True, f"Error tak terduga: {res.errors}"
    assert res.page_count == 10


def test_pdf_validator_rejects_wrong_page_count(tmp_path: Path) -> None:
    pages = [
        f"<h1>Halaman {i}</h1><p>Isi dokumentasi teknis dossier halaman {i} untuk audit.</p>"
        for i in range(1, 12)
    ]
    pages[2] += "<p>Bukti halaman utama slot gacor contohjudol.com terverifikasi.</p>"
    pdf_path = tmp_path / "wrong_11.pdf"
    _render_html_to_pdf(pages, pdf_path)

    res = validate_dossier_pdf(pdf_path, _make_claims(page_for_basic=3))
    assert res.valid is False
    assert res.page_count == 11
    assert any("wajib tepat 10" in e for e in res.errors)


def test_pdf_validator_rejects_mismatched_evidence_page(tmp_path: Path) -> None:
    pages = [
        f"<h1>Halaman {i}</h1><p>Isi dokumentasi teknis dossier halaman {i} untuk audit.</p>"
        for i in range(1, 11)
    ]
    # Teks bukti ditaruh di halaman 8, padahal claims menyebut evidence_page=7
    pages[7] += "<p>Bukti halaman utama slot gacor contohjudol.com terverifikasi.</p>"
    pdf_path = tmp_path / "mismatch.pdf"
    _render_html_to_pdf(pages, pdf_path)

    res = validate_dossier_pdf(pdf_path, _make_claims(page_for_basic=7))
    assert res.valid is False
    assert any("tidak ditemukan di halaman 7" in e for e in res.errors)


def test_pdf_validator_rejects_unredacted_secret_in_pdf(tmp_path: Path) -> None:
    pages = [
        f"<h1>Halaman {i}</h1><p>Isi dokumentasi teknis dossier halaman {i} untuk audit.</p>"
        for i in range(1, 11)
    ]
    pages[2] += "<p>Bukti halaman utama slot gacor contohjudol.com terverifikasi.</p>"
    pages[7] += "<pre>APP_KEY=base64:secretMentahYangHarusDitolak</pre>"
    pdf_path = tmp_path / "leak.pdf"
    _render_html_to_pdf(pages, pdf_path)

    res = validate_dossier_pdf(pdf_path, _make_claims(page_for_basic=3))
    assert res.valid is False
    assert any("secret mentah" in e for e in res.errors)
