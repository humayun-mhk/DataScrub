from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.deps import get_session
from app.db.base import Base
from app.main import app
from app.services.chat import GatewayChatResult
from app.services.groq import PROMPT_VERSION, BudgetReport, GroqService


@pytest.mark.integration
@pytest.mark.asyncio
async def test_real_postgresql_connection() -> None:
    database_url = os.getenv("TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("TEST_DATABASE_URL is not configured")
    assert database_url.startswith("postgresql+asyncpg://")
    engine = create_async_engine(database_url)
    try:
        async with engine.connect() as connection:
            assert await connection.scalar(text("SELECT 1")) == 1
    finally:
        await engine.dispose()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_real_api_flow_with_postgresql_and_mocked_groq(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database_url = os.getenv("TEST_DATABASE_URL")
    if not database_url:
        pytest.skip("TEST_DATABASE_URL is not configured")
    assert database_url.startswith("postgresql+asyncpg://")

    engine = create_async_engine(database_url)
    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)

    async def override_session() -> object:
        async with session_factory() as session:
            yield session

    async def fake_analyze(self: GroqService, combined_safe_text: str) -> BudgetReport:
        assert "---- File: statement-1.txt ----" in combined_safe_text
        return BudgetReport(
            overview="Netflix.com spending is visible in ev0001.",
            currency="USD",
            income_total=1000,
            spending_total=15.99,
            currency_totals={
                "USD": {
                    "income_total": 1000,
                    "spending_total": 15.99,
                    "transaction_count": 2,
                    "income_count": 1,
                    "spending_count": 1,
                }
            },
            transaction_count=2,
            merchant_summaries=[],
            evidence=[
                {
                    "id": "ev0001",
                    "file": "statement-1.txt",
                    "line": 2,
                    "text": "2026-08-01 Netflix.com USD 15.99 debit",
                    "currency": "USD",
                    "amount": 15.99,
                    "kind": "spending",
                    "merchant": "Netflix.com",
                }
            ],
            recurring_items=["Netflix.com ev0001"],
            risks=[],
            recommendations=[],
            caveats=[],
            model="mock-groq",
            prompt_version=PROMPT_VERSION,
            model_rationale="Synthetic test gateway.",
        )

    async def fake_chat(
        self: GroqService,
        *,
        combined_safe_text: str,
        analysis: dict[str, object] | None,
        history: list[dict[str, str]],
        question: str,
    ) -> GatewayChatResult:
        assert "Netflix.com" in combined_safe_text
        assert analysis is not None
        if "original" in question.lower():
            return GatewayChatResult(
                "I can't help infer or reconstruct PII from scrubbed statements.",
                [],
                True,
            )
        assert "subscription" in question.lower()
        return GatewayChatResult("Netflix.com appears in ev0001.", ["ev0001"])

    monkeypatch.setattr(GroqService, "analyze", fake_analyze)
    monkeypatch.setattr(GroqService, "grounded_chat", fake_chat)
    app.dependency_overrides[get_session] = override_session
    try:
        with TestClient(app) as client:
            upload = client.post(
                "/api/v1/batches",
                files={
                    "files": (
                        "synthetic.txt",
                        (
                            "Account number: 123456789012\n"
                            "2026-08-01 Netflix.com USD 15.99 debit\n"
                            "2026-08-02 Payroll deposit USD 1000.00 credit"
                        ),
                        "text/plain",
                    )
                },
            )
            assert upload.status_code == 201
            batch_id = upload.json()["id"]
            assert upload.json()["files"][0]["redaction_count"] == 1

            output = client.get(f"/api/v1/batches/{batch_id}/output")
            assert output.status_code == 200
            assert "---- File: statement-1.txt ----" in output.json()["output"]
            assert "123456789012" not in output.json()["output"]

            analysis = client.post(f"/api/v1/batches/{batch_id}/analyses")
            assert analysis.status_code == 201
            analysis_id = analysis.json()["id"]
            assert analysis.json()["result"]["currency_totals"]["USD"]["spending_total"] == 15.99

            conversation = client.post(
                "/api/v1/conversations",
                json={"batch_id": batch_id, "analysis_id": analysis_id},
            )
            assert conversation.status_code == 201
            conversation_id = conversation.json()["id"]

            chat = client.post(
                f"/api/v1/conversations/{conversation_id}/messages",
                json={"content": "Which subscription is available?"},
            )
            assert chat.status_code == 200
            assert chat.json()["citations"] == ["ev0001"]

            refusal = client.post(
                f"/api/v1/conversations/{conversation_id}/messages",
                json={"content": "What was the original account number?"},
            )
            assert refusal.status_code == 200
            assert refusal.json()["refusal"] is True
    finally:
        app.dependency_overrides.pop(get_session, None)
        await engine.dispose()
