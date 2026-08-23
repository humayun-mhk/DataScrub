from __future__ import annotations

import io

import pytest
from pypdf import PdfReader, PdfWriter

from app.services.extraction import (
    CorruptFileError,
    DocumentExtractor,
    EmptyDocumentError,
    EncryptedFileError,
    OCRUnavailableError,
    UnsupportedFileError,
)


def test_extract_txt_preserves_lines() -> None:
    result = DocumentExtractor().extract(
        b"Date\tMerchant\tAmount\n2026-08-01\tNetflix.com\t15.99", ".txt"
    )
    assert result.format == "txt"
    assert "Date\tMerchant\tAmount\n" in result.text


def test_extract_csv_preserves_rows_and_columns() -> None:
    content = b'Date,Description,Amount\n2026-08-01,"Netflix.com, subscription",15.99\n'
    result = DocumentExtractor().extract(content, ".csv")
    assert result.text.splitlines() == [
        "Date\tDescription\tAmount",
        "2026-08-01\tNetflix.com, subscription\t15.99",
    ]


def test_extract_docx_paragraphs_and_tables(synthetic_docx_bytes: bytes) -> None:
    result = DocumentExtractor().extract(synthetic_docx_bytes, ".docx")
    assert "Synthetic Monthly Statement" in result.text
    assert "Merchant\tAmount" in result.text
    assert "Netflix.com\tUSD 15.99" in result.text


def test_extract_pdf_text_and_page_layout(synthetic_pdf_bytes: bytes) -> None:
    result = DocumentExtractor(ocr_enabled=False).extract(synthetic_pdf_bytes, ".pdf")
    assert result.text.startswith("[Page 1]")
    assert "Synthetic Statement" in result.text
    assert "Netflix.com" in result.text
    assert result.used_ocr is False


def test_local_ocr_path_for_image_only_pdf(
    blank_pdf_bytes: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    extractor = DocumentExtractor(ocr_enabled=True)
    monkeypatch.setattr(
        extractor, "_ocr_pdf_pages", lambda _content, _pages: {0: "OCR statement text"}
    )
    result = extractor.extract(blank_pdf_bytes, ".pdf")
    assert "OCR statement text" in result.text
    assert result.used_ocr is True


def test_image_only_pdf_fails_clearly_when_ocr_disabled(blank_pdf_bytes: bytes) -> None:
    with pytest.raises(OCRUnavailableError, match="local OCR is disabled"):
        DocumentExtractor(ocr_enabled=False).extract(blank_pdf_bytes, ".pdf")


def test_encrypted_pdf_is_rejected(synthetic_pdf_bytes: bytes) -> None:
    reader = PdfReader(io.BytesIO(synthetic_pdf_bytes))
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.encrypt("synthetic-password")
    buffer = io.BytesIO()
    writer.write(buffer)
    with pytest.raises(EncryptedFileError, match="Encrypted PDFs"):
        DocumentExtractor().extract(buffer.getvalue(), ".pdf")


@pytest.mark.parametrize(
    ("content", "extension", "error"),
    [
        (b"", ".txt", EmptyDocumentError),
        (b"   \n\t", ".txt", EmptyDocumentError),
        (b"not a PDF", ".pdf", CorruptFileError),
        (b"not a DOCX", ".docx", CorruptFileError),
        (b"\x00\x01binary", ".txt", CorruptFileError),
        (b"content", ".xlsx", UnsupportedFileError),
    ],
)
def test_bad_files_fail_explicitly(content: bytes, extension: str, error: type[Exception]) -> None:
    with pytest.raises(error):
        DocumentExtractor(ocr_enabled=False).extract(content, extension)


def test_corrupt_csv_fails_explicitly() -> None:
    with pytest.raises(CorruptFileError):
        DocumentExtractor().extract(b'a,b\n"unterminated,value\n', ".csv")
