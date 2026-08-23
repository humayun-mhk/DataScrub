from __future__ import annotations

from fastapi.testclient import TestClient

from app.db.base import Base
from app.main import app


def test_requested_postgresql_tables_are_registered() -> None:
    assert set(Base.metadata.tables) == {
        "batches",
        "safe_files",
        "scrubbed_documents",
        "analyses",
        "conversations",
        "messages",
    }


def test_live_health_and_plain_frontend() -> None:
    with TestClient(app) as client:
        health = client.get("/health/live")
        page = client.get("/")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}
    assert page.status_code == 200
    assert "DataScrub" in page.text
    assert "text/html" in page.headers["content-type"]
    assert 'id="files"' in page.text
    assert "multiple" in page.text
    assert "Upload and scrub" in page.text


def test_validation_errors_do_not_echo_sensitive_input() -> None:
    synthetic_sensitive_input = "synthetic@example.test"
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/conversations/not-a-uuid/messages",
            json={"content": synthetic_sensitive_input},
        )
    assert response.status_code == 422
    assert synthetic_sensitive_input not in response.text
