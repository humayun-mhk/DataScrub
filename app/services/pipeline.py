from __future__ import annotations

from collections.abc import Sequence

from app.db.models import SafeFile
from app.services.leak_detection import ResidualPIIScanner


def combine_safe_documents(files: Sequence[SafeFile], scanner: ResidualPIIScanner) -> str:
    sections: list[str] = []
    for file in sorted(files, key=lambda item: item.ordinal):
        if file.document is None:
            raise ValueError("Safe file metadata is missing its scrubbed document")
        scanner.assert_safe(file.safe_name)
        scanner.assert_safe(file.document.text)
        sections.append(f"---- File: {file.safe_name} ----\n{file.document.text}")
    if not sections:
        raise ValueError("Batch has no scrubbed documents")
    combined = "\n\n".join(sections)
    scanner.assert_safe(combined)
    return combined
