from __future__ import annotations

import os
import tempfile
from pathlib import Path

from app.services.extraction import SUPPORTED_EXTENSIONS, DocumentExtractor
from app.services.leak_detection import ResidualPIIScanner
from app.services.scrubbing import PIIScrubber


class FolderProcessingError(ValueError):
    pass


class UnsafePathError(FolderProcessingError):
    pass


class UnsupportedFilesFoundError(FolderProcessingError):
    pass


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def discover_files(
    folder: Path,
    *,
    recursive: bool = True,
    excluded_paths: set[Path] | None = None,
) -> list[Path]:
    root = folder.resolve(strict=True)
    if not root.is_dir():
        raise UnsafePathError("Input path is not a directory")
    excluded = {path.resolve(strict=False) for path in (excluded_paths or set())}
    candidates = root.rglob("*") if recursive else root.glob("*")
    supported: list[Path] = []
    unsupported_extensions: set[str] = set()
    unsupported_count = 0

    for candidate in candidates:
        if candidate.resolve(strict=False) in excluded:
            continue
        if candidate.is_symlink():
            raise UnsafePathError("Symbolic links are not accepted")
        if not candidate.is_file():
            continue
        resolved = candidate.resolve(strict=True)
        if not _is_within(resolved, root):
            raise UnsafePathError("A discovered path escapes the input directory")
        extension = candidate.suffix.lower()
        if extension not in SUPPORTED_EXTENSIONS:
            unsupported_count += 1
            unsupported_extensions.add(extension or "[none]")
            continue
        supported.append(resolved)

    if unsupported_count:
        types = ", ".join(sorted(unsupported_extensions))
        raise UnsupportedFilesFoundError(
            f"Found {unsupported_count} unsupported file(s); extensions: {types}"
        )
    if not supported:
        raise FolderProcessingError("No supported files were found")
    return sorted(
        supported,
        key=lambda path: (
            path.relative_to(root).as_posix().casefold(),
            path.relative_to(root).as_posix(),
        ),
    )


class LocalScrubEngine:
    def __init__(
        self,
        extractor: DocumentExtractor | None = None,
        scrubber: PIIScrubber | None = None,
        scanner: ResidualPIIScanner | None = None,
    ) -> None:
        self.extractor = extractor or DocumentExtractor()
        self.scrubber = scrubber or PIIScrubber()
        self.scanner = scanner or ResidualPIIScanner()

    def process_folder(
        self,
        folder: Path,
        *,
        recursive: bool = True,
        excluded_paths: set[Path] | None = None,
    ) -> str:
        root = folder.resolve(strict=True)
        files = discover_files(root, recursive=recursive, excluded_paths=excluded_paths)
        sections: list[str] = []
        for path in files:
            try:
                content = path.read_bytes()
            except OSError as exc:
                raise FolderProcessingError("A supported file is unreadable") from exc
            extracted = self.extractor.extract(content, path.suffix)
            scrubbed = self.scrubber.scrub(extracted.text)
            self.scanner.assert_safe(scrubbed.text)

            relative_name = path.relative_to(root).as_posix().replace("\n", "_").replace("\r", "_")
            safe_name = self.scrubber.scrub(relative_name).text
            self.scanner.assert_safe(safe_name)
            sections.append(f"---- File: {safe_name} ----\n{scrubbed.text}")

        combined = "\n\n".join(sections)
        self.scanner.assert_safe(combined)
        return combined


def write_scrubbed_output(folder: Path, output: Path, *, recursive: bool = True) -> Path:
    root = folder.resolve(strict=True)
    destination = output if output.is_absolute() else root / output
    destination = destination.resolve(strict=False)
    if not _is_within(destination, root):
        raise UnsafePathError("Output must remain inside the input directory")
    if destination.exists() and destination.is_symlink():
        raise UnsafePathError("Output may not be a symbolic link")
    if not destination.parent.is_dir():
        raise UnsafePathError("Output parent directory does not exist")

    combined = LocalScrubEngine().process_folder(
        root,
        recursive=recursive,
        excluded_paths={destination},
    )
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="\n",
        dir=destination.parent,
        prefix=".datascrub-",
        suffix=".tmp",
        delete=False,
    ) as temporary:
        temporary.write(combined)
        temporary_path = Path(temporary.name)
    try:
        os.replace(temporary_path, destination)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    return destination
