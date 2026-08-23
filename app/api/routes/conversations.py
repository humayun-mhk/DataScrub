from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Header, HTTPException, Response, status
from sqlalchemy import delete, func, select
from sqlalchemy.orm import selectinload

from app.api.deps import DatabaseSession
from app.core.config import get_settings
from app.db.models import Analysis, Batch, Conversation, Message, SafeFile
from app.schemas import (
    ChatRequest,
    ChatResponse,
    ConversationCreate,
    ConversationResponse,
    MessageResponse,
)
from app.services.chat import ChatService
from app.services.groq import GroqService, GroqServiceError
from app.services.leak_detection import ResidualPIIError, ResidualPIIScanner
from app.services.scrubbing import PIIScrubber

router = APIRouter(prefix="/api/v1/conversations", tags=["conversations"])


@router.post("", response_model=ConversationResponse, status_code=status.HTTP_201_CREATED)
async def create_conversation(
    payload: ConversationCreate,
    session: DatabaseSession,
    response: Response,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> Conversation:
    safe_key = _validate_idempotency_key(idempotency_key)
    batch = await session.get(Batch, payload.batch_id)
    if batch is None:
        raise HTTPException(status_code=404, detail="Batch not found")
    if safe_key is not None:
        existing = await session.scalar(
            select(Conversation).where(
                Conversation.batch_id == batch.id,
                Conversation.idempotency_key == safe_key,
            )
        )
        if existing is not None:
            response.status_code = status.HTTP_200_OK
            return existing
    if payload.analysis_id is not None:
        analysis = await session.get(Analysis, payload.analysis_id)
        if analysis is None or analysis.batch_id != batch.id:
            raise HTTPException(status_code=400, detail="Analysis does not belong to the batch")
    conversation = Conversation(
        batch_id=batch.id,
        analysis_id=payload.analysis_id,
        idempotency_key=safe_key,
    )
    session.add(conversation)
    await session.commit()
    await session.refresh(conversation)
    return conversation


@router.get("/{conversation_id}/messages", response_model=list[MessageResponse])
async def list_messages(conversation_id: uuid.UUID, session: DatabaseSession) -> list[Message]:
    exists = await session.get(Conversation, conversation_id)
    if exists is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    messages = await session.scalars(
        select(Message)
        .where(Message.conversation_id == conversation_id)
        .order_by(Message.sequence.asc())
    )
    return list(messages)


@router.post("/{conversation_id}/messages", response_model=ChatResponse)
async def send_message(
    conversation_id: uuid.UUID,
    payload: ChatRequest,
    session: DatabaseSession,
    response: Response,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> ChatResponse:
    settings = get_settings()
    safe_key = _validate_idempotency_key(idempotency_key)
    query = (
        select(Conversation)
        .where(Conversation.id == conversation_id)
        .options(
            selectinload(Conversation.batch)
            .selectinload(Batch.files)
            .selectinload(SafeFile.document),
            selectinload(Conversation.analysis),
        )
    )
    conversation = await session.scalar(query)
    if conversation is None:
        raise HTTPException(status_code=404, detail="Conversation not found")
    if safe_key is not None:
        existing_user = await session.scalar(
            select(Message).where(
                Message.conversation_id == conversation_id,
                Message.idempotency_key == safe_key,
                Message.role == "user",
            )
        )
        if existing_user is not None:
            existing_assistant = await session.scalar(
                select(Message).where(
                    Message.conversation_id == conversation_id,
                    Message.sequence == existing_user.sequence + 1,
                    Message.role == "assistant",
                )
            )
            if existing_assistant is not None:
                response.status_code = status.HTTP_200_OK
                return ChatResponse(
                    user=MessageResponse.model_validate(existing_user),
                    assistant=MessageResponse.model_validate(existing_assistant),
                    citations=[],
                    refusal=False,
                )

    scanner = ResidualPIIScanner(settings.default_phone_region)
    scrubber = PIIScrubber(settings.default_phone_region)

    history_rows = await session.scalars(
        select(Message)
        .where(Message.conversation_id == conversation_id)
        .order_by(Message.sequence.desc())
        .limit(settings.chat_history_messages)
    )
    history_messages = list(reversed(list(history_rows)))
    history = [{"role": item.role, "content": item.content} for item in history_messages]
    analysis_result = conversation.analysis.result if conversation.analysis is not None else None

    try:
        chat_result = await ChatService(
            scrubber=scrubber,
            scanner=scanner,
            gateway=GroqService(settings, scanner, scrubber),
        ).answer(
            files=conversation.batch.files,
            analysis=analysis_result,
            history=history,
            raw_question=payload.content,
        )
    except ResidualPIIError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except GroqServiceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    await session.execute(
        select(Conversation).where(Conversation.id == conversation_id).with_for_update()
    )
    current_sequence = await session.scalar(
        select(func.coalesce(func.max(Message.sequence), 0)).where(
            Message.conversation_id == conversation_id
        )
    )
    next_sequence = int(current_sequence or 0) + 1
    user_message = Message(
        conversation_id=conversation_id,
        role="user",
        content=chat_result.safe_question,
        sequence=next_sequence,
        idempotency_key=safe_key,
    )
    assistant_message = Message(
        conversation_id=conversation_id,
        role="assistant",
        content=chat_result.answer,
        sequence=next_sequence + 1,
    )
    session.add_all([user_message, assistant_message])
    await session.commit()
    await _trim_history(session, conversation_id, settings.max_chat_messages_stored)
    await session.commit()
    await session.refresh(user_message)
    await session.refresh(assistant_message)
    return ChatResponse(
        user=MessageResponse.model_validate(user_message),
        assistant=MessageResponse.model_validate(assistant_message),
        citations=chat_result.citations,
        refusal=chat_result.refusal,
    )


async def _trim_history(
    session: DatabaseSession, conversation_id: uuid.UUID, max_messages: int
) -> None:
    cutoff = await session.scalar(
        select(Message.sequence)
        .where(Message.conversation_id == conversation_id)
        .order_by(Message.sequence.desc())
        .offset(max_messages - 1)
        .limit(1)
    )
    if cutoff is None:
        return
    await session.execute(
        delete(Message).where(
            Message.conversation_id == conversation_id,
            Message.sequence < int(cutoff),
        )
    )


def _validate_idempotency_key(value: str | None) -> str | None:
    if value is None:
        return None
    key = value.strip()
    if not key:
        return None
    if len(key) > 120 or any(ord(character) < 32 or ord(character) == 127 for character in key):
        raise HTTPException(status_code=400, detail="Invalid idempotency key")
    return key
