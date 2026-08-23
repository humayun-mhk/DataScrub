from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from app.db.models import SafeFile
from app.services.leak_detection import ResidualPIIScanner
from app.services.pipeline import combine_safe_documents
from app.services.scrubbing import PIIScrubber


class GroundedChatGateway(Protocol):
    async def grounded_chat(
        self,
        *,
        combined_safe_text: str,
        analysis: dict[str, Any] | None,
        history: list[dict[str, str]],
        question: str,
    ) -> GatewayChatResult: ...


@dataclass(frozen=True, slots=True)
class GatewayChatResult:
    answer: str
    citations: list[str]
    refusal: bool = False


@dataclass(frozen=True, slots=True)
class GroundedChatResult:
    safe_question: str
    answer: str
    citations: list[str]
    refusal: bool = False


class ChatService:
    """Prepare a scrubbed, leak-checked and document-grounded chat turn."""

    def __init__(
        self,
        *,
        scrubber: PIIScrubber,
        scanner: ResidualPIIScanner,
        gateway: GroundedChatGateway,
    ) -> None:
        self.scrubber = scrubber
        self.scanner = scanner
        self.gateway = gateway

    async def answer(
        self,
        *,
        files: Sequence[SafeFile],
        analysis: dict[str, Any] | None,
        history: list[dict[str, str]],
        raw_question: str,
    ) -> GroundedChatResult:
        safe_question = self.scrubber.scrub(raw_question).text
        if not safe_question:
            raise ValueError("Question is empty after normalization")
        self.scanner.assert_safe(safe_question)
        combined = combine_safe_documents(files, self.scanner)
        result = await self.gateway.grounded_chat(
            combined_safe_text=combined,
            analysis=analysis,
            history=history,
            question=safe_question,
        )
        self.scanner.assert_safe(result.answer)
        for citation in result.citations:
            self.scanner.assert_safe(citation)
        return GroundedChatResult(
            safe_question=safe_question,
            answer=result.answer,
            citations=result.citations,
            refusal=result.refusal,
        )
