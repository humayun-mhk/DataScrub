from __future__ import annotations

from pathlib import Path

from app.services.extraction import DocumentExtractor
from scripts.generate_demo_files import main as generate_demo_files

ROOT = Path(__file__).resolve().parents[1]


def test_frontend_calls_real_api_and_never_uses_inner_html() -> None:
    html = (ROOT / "app" / "static" / "index.html").read_text(encoding="utf-8")
    js = (ROOT / "app" / "static" / "app.js").read_text(encoding="utf-8")

    assert 'id="files"' in html
    assert "multiple" in html
    assert "/api/v1/batches" in js
    assert "/api/v1/conversations" in js
    assert "/health/ready" in js
    assert "innerHTML" not in js
    assert "textContent" in js


def test_synthetic_demo_generator_outputs_extractable_files() -> None:
    demo_dir = ROOT / ".runtime-temp" / "demo-smoke"
    demo_dir.mkdir(parents=True, exist_ok=True)
    assert generate_demo_files([str(demo_dir)]) == 0
    expected = {
        "demo-statement.txt",
        "demo-transactions.csv",
        "demo-card.docx",
        "demo-wallet.pdf",
    }
    assert {path.name for path in demo_dir.iterdir()} == expected
    extractor = DocumentExtractor(ocr_enabled=False)
    for path in demo_dir.iterdir():
        result = extractor.extract(path.read_bytes(), path.suffix)
        assert "Synthetic" in result.text
