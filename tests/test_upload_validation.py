from __future__ import annotations

import pytest

from app.services.upload_validation import (
    UploadValidationError,
    validate_content_signature,
    validate_upload_metadata,
)


def test_upload_metadata_accepts_supported_safe_names() -> None:
    result = validate_upload_metadata("statement.csv", "text/csv; charset=utf-8")
    assert result.extension == ".csv"
    assert result.media_type == "text/csv"


@pytest.mark.parametrize(
    "filename",
    [
        "../statement.pdf",
        r"..\statement.pdf",
        "statement.zip.docx",
        ".hidden.txt",
        "statement.exe",
        "bad:name.txt",
    ],
)
def test_upload_metadata_rejects_traversal_archive_and_unsafe_names(filename: str) -> None:
    with pytest.raises(UploadValidationError):
        validate_upload_metadata(filename, "application/octet-stream")


def test_upload_metadata_rejects_mime_mismatch() -> None:
    with pytest.raises(UploadValidationError, match="media type"):
        validate_upload_metadata("statement.pdf", "text/plain")


def test_pdf_signature_must_match_extension() -> None:
    validate_content_signature(b"%PDF-1.7 synthetic", ".pdf")
    with pytest.raises(UploadValidationError, match="PDF signature"):
        validate_content_signature(b"not a pdf", ".pdf")


def test_docx_signature_and_required_parts_are_checked(synthetic_docx_bytes: bytes) -> None:
    validate_content_signature(synthetic_docx_bytes, ".docx")
    with pytest.raises(UploadValidationError):
        validate_content_signature(b"PK\x03\x04not really docx", ".docx")


def test_text_like_uploads_reject_binary_or_archive_magic() -> None:
    with pytest.raises(UploadValidationError):
        validate_content_signature(b"PK\x03\x04archive", ".txt")
    with pytest.raises(UploadValidationError):
        validate_content_signature(b"MZ executable", ".csv")
    with pytest.raises(UploadValidationError):
        validate_content_signature(b"hello\x00world", ".txt")
