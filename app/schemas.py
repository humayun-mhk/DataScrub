from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class SafeFileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    ordinal: int
    safe_name: str
    format: str
    media_type: str
    byte_size: int
    used_ocr: bool
    char_count: int
    redaction_count: int
    redaction_categories: dict[str, int]
    created_at: datetime


class BatchResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    status: str
    safe_error: str | None = None
    files: list[SafeFileResponse]
    created_at: datetime
    updated_at: datetime


class BatchStatusResponse(BaseModel):
    id: uuid.UUID
    status: str
    safe_error: str | None = None
    file_count: int
    created_at: datetime
    updated_at: datetime


class BatchOutputResponse(BaseModel):
    id: uuid.UUID
    status: str
    output: str


class AnalysisResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    batch_id: uuid.UUID
    model: str
    prompt_version: str
    result: dict[str, Any]
    created_at: datetime


class ConversationCreate(BaseModel):
    batch_id: uuid.UUID
    analysis_id: uuid.UUID | None = None


class ConversationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    batch_id: uuid.UUID
    analysis_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class ChatRequest(BaseModel):
    content: str = Field(min_length=1, max_length=4_000)


class MessageResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    conversation_id: uuid.UUID
    role: Literal["user", "assistant"]
    content: str
    sequence: int
    created_at: datetime


class ChatResponse(BaseModel):
    user: MessageResponse
    assistant: MessageResponse
    citations: list[str] = Field(default_factory=list, max_length=50)
    refusal: bool = False


class HealthResponse(BaseModel):
    status: Literal["ok"]
