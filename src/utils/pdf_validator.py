"""Strict 10-page PDF dossier validator (size, page count, text layer, Hal. 2 completeness, evidence_page sync, secret leak)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from pypdf import PdfReader

from src.config import get_settings
from src.models.claims import ClaimsDetailDocument, ClaimsDocument
from src.utils.redactor import has_unredacted_secret
from src.utils.verifier import normalize_for_match


@dataclass(slots=True)
class PdfValidationResult:
    """Detailed validation result for a built dossier.pdf."""

    valid: bool
    page_count: int
    size_bytes: int
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def validate_dossier_pdf(
    pdf_path: Path,
    claims: ClaimsDetailDocument | ClaimsDocument,
    *,
    min_chars_per_page: int = 30,
    require_full_page2_json: bool = False,
) -> PdfValidationResult:
    """Validate PDF against Handbook & PRD rules: <=25MB, 10 pages, text layer, page sync, no leaks."""
    settings = get_settings()
    errors: list[str] = []
    warnings: list[str] = []

    if not pdf_path.exists():
        return PdfValidationResult(
            valid=False,
            page_count=0,
            size_bytes=0,
            errors=[f"File PDF tidak ditemukan: {pdf_path}"],
        )

    size_bytes = pdf_path.stat().st_size
    max_bytes = settings.MAX_PDF_MB * 1024 * 1024
    if size_bytes == 0:
        errors.append("File PDF kosong (0 bytes).")
    elif size_bytes > max_bytes:
        errors.append(f"Ukuran PDF ({size_bytes} bytes) melebihi batas {settings.MAX_PDF_MB} MB.")

    try:
        reader = PdfReader(str(pdf_path))
    except Exception as exc:
        return PdfValidationResult(
            valid=False,
            page_count=0,
            size_bytes=size_bytes,
            errors=[f"Gagal membaca PDF dengan pypdf: {exc}"],
        )

    page_count = len(reader.pages)
    if page_count != settings.EXPECTED_PDF_PAGES:
        errors.append(
            f"Jumlah halaman PDF wajib tepat {settings.EXPECTED_PDF_PAGES}, ditemukan {page_count}."
        )

    page_texts_norm: list[str] = []
    for idx, page in enumerate(reader.pages, start=1):
        txt = page.extract_text() or ""
        page_texts_norm.append(normalize_for_match(txt))
        if len(txt.strip()) < min_chars_per_page:
            errors.append(
                f"Halaman {idx} tidak memiliki text layer memadai ({len(txt.strip())} karakter)."
            )
        if has_unredacted_secret(txt):
            errors.append(f"Terdeteksi potensi secret mentah belum ter-redaksi di halaman {idx}.")

    # Ensure Hal. 2 has complete portal claims.json (not truncated mid-cluster)
    if require_full_page2_json and page_count >= 2:
        p2 = page_texts_norm[1]
        for req_key in ('"claims"', '"cluster_claim"', '"ai_used"', '"contact"'):
            if req_key not in p2:
                errors.append(f"Halaman 2 tidak memuat field wajib {req_key} secara utuh (JSON terpotong).")

    # Verify each enabled claim's evidence_excerpt appears on its declared evidence_page
    if isinstance(claims, ClaimsDetailDocument):
        for item in claims.items:
            if not item.enabled:
                continue
            if item.item_code.startswith("DEEP_"):
                errors.append(f"{item.item_code}: item DEEP_* sudah dihapus dan tidak diterima situs.")
                continue
            pno = item.evidence_page
            if pno < 1 or pno > page_count:
                errors.append(
                    f"{item.item_code}: evidence_page={pno} di luar rentang halaman PDF (1..{page_count})."
                )
                continue

            page_norm = page_texts_norm[pno - 1]
            excerpt_norm = normalize_for_match(item.evidence_excerpt)
            if not excerpt_norm:
                continue

            if excerpt_norm in page_norm:
                continue

            anchor = excerpt_norm[:48].strip()
            if len(excerpt_norm) > 60 and len(anchor) >= 24 and anchor in page_norm:
                warnings.append(
                    f"{item.item_code}: kecocokan parsial anchor pada halaman {pno} (kemungkinan terpotong/wrap)."
                )
                continue

            errors.append(
                f"{item.item_code}: teks bukti '{item.evidence_excerpt[:60]}...' tidak ditemukan di halaman {pno}."
            )

    return PdfValidationResult(
        valid=len(errors) == 0,
        page_count=page_count,
        size_bytes=size_bytes,
        errors=errors,
        warnings=warnings,
    )
