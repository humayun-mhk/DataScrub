from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePosixPath, PureWindowsPath

from app.services.extraction import SUPPORTED_EXTENSIONS

ALLOWED_MEDIA_TYPES: dict[str, frozenset[str]] = {
    ".pdf": frozenset({"application/pdf", "application/x-pdf", "application/octet-stream"}),
    ".docx": frozenset(
        {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/octet-stream",
        }
    ),
    ".csv": frozenset(
        {
            "text/csv",
            "application/csv",
            "application/vnd.ms-excel",
            "text/plain",
            "application/octet-stream",
        }
    ),
    ".txt": frozenset({"text/plain", "application/octet-stream"}),
}

_ARCHIVE_SUFFIXES = {
    ".7z",
    ".bz2",
    ".gz",
    ".rar",
    ".tar",
    ".tgz",
    ".xz",
    ".zip",
}
_CONTROL_OR_SEPARATOR = re.compile(r"[\x00-\x1f\x7f/\\:]")
_BLOCKED_MAGIC = (b"MZ", b"\x7fELF", b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"%PDF-")


class UploadValidationError(ValueError):
    """Safe upload validation error. Messages never include user filenames or content."""


@dataclass(frozen=True, slots=True)
class ValidatedUpload:
    extension: str
    media_type: str


def validate_upload_metadata(filename: str | None, media_type: str | None) -> ValidatedUpload:
    if not filename:
        raise UploadValidationError("Each upload must include a filename")
    candidate = filename.strip()
    windows_name = PureWindowsPath(candidate).name
    posix_name = PurePosixPath(candidate).name
    if candidate != windows_name or candidate != posix_name:
        raise UploadValidationError("Filenames must not contain paths")
    if candidate in {".", ".."} or candidate.startswith("."):
        raise UploadValidationError("Filenames must be ordinary visible files")
    if len(candidate) > 255 or _CONTROL_OR_SEPARATOR.search(candidate):
        raise UploadValidationError("Filename is not allowed")

    path = Path(candidate)
    extension = path.suffix.lower()
    if extension not in SUPPORTED_EXTENSIONS:
        raise UploadValidationError("One or more file types are unsupported")
    previous_suffixes = {suffix.lower() for suffix in path.suffixes[:-1]}
    if previous_suffixes & _ARCHIVE_SUFFIXES:
        raise UploadValidationError("Nested archive-style filenames are not allowed")

    normalized_media_type = (media_type or "application/octet-stream").split(";", 1)[0].lower()
    if normalized_media_type not in ALLOWED_MEDIA_TYPES[extension]:
        raise UploadValidationError("Upload media type does not match the file extension")
    return ValidatedUpload(extension=extension, media_type=normalized_media_type)


def validate_content_signature(content: bytes, extension: str) -> None:
    if not content:
        raise UploadValidationError("Uploaded files must not be empty")
    if extension == ".pdf":
        if not content.startswith(b"%PDF-"):
            raise UploadValidationError("PDF signature is invalid")
        return
    if extension == ".docx":
        if not content.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
            raise UploadValidationError("DOCX signature is invalid")
        try:
            with zipfile.ZipFile(BytesIO(content)) as archive:
                names = set(archive.namelist())
        except (zipfile.BadZipFile, ValueError) as exc:
            raise UploadValidationError("DOCX package is invalid") from exc
        if "[Content_Types].xml" not in names or "word/document.xml" not in names:
            raise UploadValidationError("DOCX package is missing required parts")
        return

    if any(content.startswith(magic) for magic in _BLOCKED_MAGIC):
        raise UploadValidationError("Text-like uploads must not be binary or archives")
    if b"\x00" in content[:8192]:
        raise UploadValidationError("Text-like uploads must not contain binary data")
