from fastapi import APIRouter
from sqlalchemy import text

from app.api.deps import DatabaseSession
from app.schemas import HealthResponse

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", response_model=HealthResponse)
async def live() -> HealthResponse:
    return HealthResponse(status="ok")


@router.get("/ready", response_model=HealthResponse)
async def ready(session: DatabaseSession) -> HealthResponse:
    await session.execute(text("SELECT 1"))
    return HealthResponse(status="ok")
