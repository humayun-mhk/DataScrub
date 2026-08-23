import logging
from typing import Any

_BLOCKED_KEYS = {
    "body",
    "content",
    "document",
    "file",
    "filename",
    "message",
    "prompt",
    "question",
    "raw",
    "text",
    "upload",
}


class PrivacyFilter(logging.Filter):
    """Prevent structured log extras from carrying statement or prompt content."""

    def filter(self, record: logging.LogRecord) -> bool:
        for key in _BLOCKED_KEYS:
            if hasattr(record, key):
                setattr(record, key, "[BLOCKED]")
        return True


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.addFilter(PrivacyFilter())
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
    logging.getLogger("multipart").setLevel(logging.WARNING)


def safe_event(logger: logging.Logger, event: str, **metadata: Any) -> None:
    safe_metadata = {key: value for key, value in metadata.items() if key not in _BLOCKED_KEYS}
    logger.info(event, extra=safe_metadata)
