from __future__ import annotations

import logging
import uuid
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.api.deps import DatabaseSession
from app.core.config import get_settings
from app.db.models import Analysis, Batch, SafeFile
from app.schemas import AnalysisResponse
from app.services.groq import PROMPT_VERSION, GroqService, GroqServiceError
from app.services.leak_detection import ResidualPIIError, ResidualPIIScanner
from app.services.pipeline import combine_safe_documents
from app.services.scrubbing import PIIScrubber

router = APIRouter(prefix="/api/v1", tags=["analyses"])
logger = logging.getLogger(__name__)


@router.post(
    "/batches/{batch_id}/analyses",
    response_model=AnalysisResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_analysis(
    batch_id: uuid.UUID,
    session: DatabaseSession,
    response: Response,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> Analysis:
    settings = get_settings()
    safe_key = _validate_idempotency_key(idempotency_key)
    query = (
        select(Batch)
        .where(Batch.id == batch_id)
        .options(selectinload(Batch.files).selectinload(SafeFile.document))
    )
    batch = await session.scalar(query)
    if batch is None:
        raise HTTPException(status_code=404, detail="Batch not found")
    if batch.status not in {"ready", "analyzed"}:
        raise HTTPException(status_code=409, detail="Batch is not ready for analysis")
    if safe_key is not None:
        existing = await session.scalar(
            select(Analysis).where(
                Analysis.batch_id == batch.id,
                Analysis.idempotency_key == safe_key,
            )
        )
        if existing is not None:
            response.status_code = status.HTTP_200_OK
            return existing
    scanner = ResidualPIIScanner(settings.default_phone_region)
    scrubber = PIIScrubber(settings.default_phone_region)
    try:
        combined = combine_safe_documents(batch.files, scanner)
        report = await GroqService(settings, scanner, scrubber).analyze(combined)
        scanner.assert_safe(report.model_dump_json())
    except ResidualPIIError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except GroqServiceError as exc:
        logger.warning("groq_analysis_failed batch_id=%s reason=%s", batch.id, str(exc))
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    analysis = Analysis(
        batch_id=batch.id,
        model=settings.groq_model,
        prompt_version=PROMPT_VERSION,
        idempotency_key=safe_key,
        result=report.model_dump(mode="json"),
    )
    session.add(analysis)
    batch.status = "analyzed"
    await session.commit()
    await session.refresh(analysis)
    return analysis


def _validate_idempotency_key(value: str | None) -> str | None:
    if value is None:
        return None
    key = value.strip()
    if not key:
        return None
    if len(key) > 120 or any(ord(character) < 32 or ord(character) == 127 for character in key):
        raise HTTPException(status_code=400, detail="Invalid idempotency key")
    return key


@router.get("/analyses/{analysis_id}", response_model=AnalysisResponse)
async def get_analysis(analysis_id: uuid.UUID, session: DatabaseSession) -> Analysis:
    analysis = await session.get(Analysis, analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return analysis
