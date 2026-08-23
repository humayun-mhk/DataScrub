from __future__ import annotations

from pathlib import Path

import pytest

from app.cli import main
from app.services.folder_engine import (
    FolderProcessingError,
    LocalScrubEngine,
    UnsafePathError,
    UnsupportedFilesFoundError,
    discover_files,
    write_scrubbed_output,
)


def test_discovery_order_headers_and_scrubbing(tmp_path: Path) -> None:
    nested = tmp_path / "nested"
    nested.mkdir()
    (tmp_path / "B.csv").write_text(
        "Date,Merchant,Amount\n2026-08-02,Netflix.com,15.99", encoding="utf-8"
    )
    (tmp_path / "a.txt").write_text(
        "Email: synthetic@example.test\n2026-08-01 Grocery USD 20.00", encoding="utf-8"
    )
    (nested / "c.txt").write_text("Account number: 123456789012", encoding="utf-8")

    output = LocalScrubEngine().process_folder(tmp_path)
    headers = [line for line in output.splitlines() if line.startswith("---- File:")]
    assert headers == [
        "---- File: a.txt ----",
        "---- File: B.csv ----",
        "---- File: nested/c.txt ----",
    ]
    assert "synthetic@example.test" not in output
    assert "123456789012" not in output
    assert "[REDACTED_EMAIL]" in output
    assert "[REDACTED_ACCOUNT]" in output
    assert "Netflix.com" in output


def test_discovery_has_no_hardcoded_names(tmp_path: Path) -> None:
    names = ["alpha-91.txt", "unseen_layout.csv", "zeta statement.txt"]
    for name in names:
        (tmp_path / name).write_text("Merchant USD 1.00", encoding="utf-8")
    found = discover_files(tmp_path)
    assert {path.name for path in found} == set(names)


def test_unsupported_files_are_never_silently_skipped(tmp_path: Path) -> None:
    (tmp_path / "statement.txt").write_text("Safe synthetic statement", encoding="utf-8")
    (tmp_path / "notes.md").write_text("Synthetic notes", encoding="utf-8")
    with pytest.raises(UnsupportedFilesFoundError, match="1 unsupported"):
        discover_files(tmp_path)


def test_empty_folder_fails_explicitly(tmp_path: Path) -> None:
    with pytest.raises(FolderProcessingError, match="No supported"):
        discover_files(tmp_path)


def test_unreadable_file_is_not_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "statement.txt"
    target.write_text("Synthetic", encoding="utf-8")
    original = Path.read_bytes

    def denied(path: Path) -> bytes:
        if path == target:
            raise PermissionError("synthetic denial")
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", denied)
    with pytest.raises(FolderProcessingError, match="unreadable"):
        LocalScrubEngine().process_folder(tmp_path)


def test_output_path_must_stay_inside_input_folder(tmp_path: Path) -> None:
    (tmp_path / "statement.txt").write_text("Synthetic", encoding="utf-8")
    with pytest.raises(UnsafePathError, match="inside"):
        write_scrubbed_output(tmp_path, tmp_path.parent / "outside.txt")


def test_input_must_be_directory(tmp_path: Path) -> None:
    file = tmp_path / "statement.txt"
    file.write_text("Synthetic", encoding="utf-8")
    with pytest.raises(UnsafePathError, match="directory"):
        discover_files(file)


def test_cli_writes_atomic_scrubbed_output_and_excludes_previous_output(tmp_path: Path) -> None:
    (tmp_path / "one.txt").write_text(
        "Address: 123 Example Street\nNetflix.com USD 15.99", encoding="utf-8"
    )
    assert main([str(tmp_path)]) == 0
    destination = tmp_path / "scrubbed_output.txt"
    first = destination.read_text(encoding="utf-8")
    assert "---- File: one.txt ----" in first
    assert "[REDACTED_ADDRESS]" in first
    assert "123 Example Street" not in first
    assert main([str(tmp_path)]) == 0
    assert destination.read_text(encoding="utf-8") == first
