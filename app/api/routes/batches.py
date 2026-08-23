from __future__ import annotations

import tempfile
import uuid
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, File, Header, HTTPException, Response, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.api.deps import DatabaseSession
from app.core.config import get_settings
from app.db.models import Batch, SafeFile, ScrubbedDocument
from app.schemas import BatchOutputResponse, BatchResponse, BatchStatusResponse
from app.services.extraction import DocumentExtractor, ExtractionError
from app.services.leak_detection import ResidualPIIError, ResidualPIIScanner
from app.services.pipeline import combine_safe_documents
from app.services.scrubbing import PIIScrubber
from app.services.upload_validation import (
    UploadValidationError,
    validate_content_signature,
    validate_upload_metadata,
)

router = APIRouter(prefix="/api/v1/batches", tags=["batches"])
_MEDIA_TYPES = {
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".csv": "text/csv",
    ".txt": "text/plain",
}


def _services() -> tuple[DocumentExtractor, PIIScrubber, ResidualPIIScanner]:
    settings = get_settings()
    extractor = DocumentExtractor(
        max_pdf_pages=settings.max_pdf_pages,
        max_document_chars=settings.max_document_chars,
        ocr_enabled=settings.ocr_enabled,
        ocr_language=settings.ocr_language,
    )
    scrubber = PIIScrubber(settings.default_phone_region)
    scanner = ResidualPIIScanner(settings.default_phone_region)
    return extractor, scrubber, scanner


def _validate_idempotency_key(value: str | None) -> str | None:
    if value is None:
        return None
    key = value.strip()
    if not key:
        return None
    if len(key) > 120 or any(ord(character) < 32 or ord(character) == 127 for character in key):
        raise HTTPException(status_code=400, detail="Invalid idempotency key")
    return key


@router.post("", response_model=BatchResponse, status_code=status.HTTP_201_CREATED)
async def create_batch(
    files: Annotated[list[UploadFile], File(description="PDF, DOCX, CSV, or TXT statements")],
    session: DatabaseSession,
    response: Response,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> Batch:
    settings = get_settings()
    if not files or len(files) > settings.max_files_per_batch:
        raise HTTPException(status_code=400, detail="Invalid number of files")
    safe_key = _validate_idempotency_key(idempotency_key)
    if safe_key is not None:
        existing = await session.scalar(
            select(Batch)
            .where(Batch.idempotency_key == safe_key)
            .options(selectinload(Batch.files).selectinload(SafeFile.document))
        )
        if existing is not None:
            response.status_code = status.HTTP_200_OK
            return existing

    extractor, scrubber, scanner = _services()
    batch = Batch(status="processing", idempotency_key=safe_key)
    session.add(batch)
    await session.flush()
    batch_id = batch.id
    total_bytes = 0

    try:
        with tempfile.TemporaryDirectory(prefix="datascrub-upload-") as temp_dir:
            temp_root = Path(temp_dir).resolve()
            for ordinal, upload in enumerate(files, start=1):
                validated = validate_upload_metadata(upload.filename, upload.content_type)
                content = await upload.read(settings.max_file_bytes + 1)
                if len(content) > settings.max_file_bytes:
                    raise HTTPException(status_code=413, detail="A file exceeds MAX_FILE_BYTES")
                total_bytes += len(content)
                if total_bytes > settings.max_batch_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail="The upload exceeds MAX_BATCH_BYTES",
                    )
                validate_content_signature(content, validated.extension)

                temp_path = (temp_root / f"{batch_id}-{ordinal}.upload").resolve()
                if not str(temp_path).startswith(str(temp_root)):
                    raise HTTPException(status_code=400, detail="Unsafe upload storage path")
                temp_path.write_bytes(content)
                try:
                    extracted = extractor.extract(temp_path.read_bytes(), validated.extension)
                finally:
                    temp_path.unlink(missing_ok=True)
                scrubbed = scrubber.scrub(extracted.text)
                scanner.assert_safe(scrubbed.text)
                safe_name = f"statement-{ordinal}.{extracted.format}"
                scanner.assert_safe(safe_name)

                safe_file = SafeFile(
                    batch_id=batch_id,
                    ordinal=ordinal,
                    safe_name=safe_name,
                    format=extracted.format,
                    media_type=_MEDIA_TYPES[validated.extension],
                    byte_size=len(content),
                    used_ocr=extracted.used_ocr,
                )
                safe_file.document = ScrubbedDocument(
                    text=scrubbed.text,
                    char_count=len(scrubbed.text),
                    redaction_count=scrubbed.redaction_count,
                    redaction_categories=scrubbed.categories,
                )
                session.add(safe_file)
                del content
        batch.status = "ready"
        await session.commit()
    except HTTPException:
        await _commit_failed_batch(session, batch_id, safe_key, "Upload could not be processed")
        raise
    except (ExtractionError, ResidualPIIError, UploadValidationError) as exc:
        await _commit_failed_batch(session, batch_id, safe_key, str(exc))
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    finally:
        for upload in files:
            await upload.close()

    query = (
        select(Batch)
        .where(Batch.id == batch_id)
        .options(selectinload(Batch.files).selectinload(SafeFile.document))
    )
    stored = await session.scalar(query)
    if stored is None:  # pragma: no cover - defensive database consistency check
        raise HTTPException(status_code=500, detail="Stored batch could not be loaded")
    return stored


async def _commit_failed_batch(
    session: DatabaseSession, batch_id: uuid.UUID, idempotency_key: str | None, safe_error: str
) -> None:
    await session.rollback()
    failed = Batch(
        id=batch_id,
        status="failed",
        safe_error=safe_error[:200],
        idempotency_key=idempotency_key,
    )
    session.add(failed)
    await session.commit()


@router.get("/{batch_id}/status", response_model=BatchStatusResponse)
async def get_batch_status(batch_id: uuid.UUID, session: DatabaseSession) -> BatchStatusResponse:
    batch = await session.get(Batch, batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail="Batch not found")
    file_count = await session.scalar(
        select(func.count(SafeFile.id)).where(SafeFile.batch_id == batch.id)
    )
    return BatchStatusResponse(
        id=batch.id,
        status=batch.status,
        safe_error=batch.safe_error,
        file_count=int(file_count or 0),
        created_at=batch.created_at,
        updated_at=batch.updated_at,
    )


@router.get("/{batch_id}/output", response_model=BatchOutputResponse)
async def get_batch_output(batch_id: uuid.UUID, session: DatabaseSession) -> BatchOutputResponse:
    settings = get_settings()
    query = (
        select(Batch)
        .where(Batch.id == batch_id)
        .options(selectinload(Batch.files).selectinload(SafeFile.document))
    )
    batch = await session.scalar(query)
    if batch is None:
        raise HTTPException(status_code=404, detail="Batch not found")
    if batch.status not in {"ready", "analyzed"}:
        raise HTTPException(status_code=409, detail="Batch output is not ready")
    scanner = ResidualPIIScanner(settings.default_phone_region)
    try:
        output = combine_safe_documents(batch.files, scanner)
    except (ResidualPIIError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return BatchOutputResponse(id=batch.id, status=batch.status, output=output)


@router.get("/{batch_id}", response_model=BatchResponse)
async def get_batch(batch_id: uuid.UUID, session: DatabaseSession) -> Batch:
    query = (
        select(Batch)
        .where(Batch.id == batch_id)
        .options(selectinload(Batch.files).selectinload(SafeFile.document))
    )
    batch = await session.scalar(query)
    if batch is None:
        raise HTTPException(status_code=404, detail="Batch not found")
    return batch
