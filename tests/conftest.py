from __future__ import annotations

import io
import re
import shutil
from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

import pytest
from docx import Document
from reportlab.pdfgen import canvas


@pytest.fixture
def tmp_path(request: pytest.FixtureRequest) -> Iterator[Path]:
    """Provide isolated test paths without pytest's restrictive Windows ACL."""
    root = Path(__file__).parent / ".datascrub-test-work"
    root.mkdir(exist_ok=True)
    test_name = re.sub(r"[^A-Za-z0-9_.-]+", "-", request.node.name)[:60]
    path = root / f"{test_name}-{uuid4().hex}"
    path.mkdir()
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def synthetic_docx_bytes() -> bytes:
    document = Document()
    document.add_paragraph("Synthetic Monthly Statement")
    table = document.add_table(rows=2, cols=2)
    table.cell(0, 0).text = "Merchant"
    table.cell(0, 1).text = "Amount"
    table.cell(1, 0).text = "Netflix.com"
    table.cell(1, 1).text = "USD 15.99"
    buffer = io.BytesIO()
    document.save(buffer)
    return buffer.getvalue()


@pytest.fixture
def synthetic_pdf_bytes() -> bytes:
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer)
    pdf.drawString(72, 750, "Synthetic Statement - Netflix.com - USD 15.99")
    pdf.save()
    return buffer.getvalue()


@pytest.fixture
def blank_pdf_bytes() -> bytes:
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer)
    pdf.showPage()
    pdf.save()
    return buffer.getvalue()
