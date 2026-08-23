from __future__ import annotations

import argparse
import sys
from pathlib import Path

from app.services.extraction import ExtractionError
from app.services.folder_engine import FolderProcessingError, write_scrubbed_output
from app.services.leak_detection import ResidualPIIError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="datascrub",
        description="Locally extract and scrub all supported statements in a folder.",
    )
    parser.add_argument("folder", nargs="?", type=Path, default=Path.cwd())
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("scrubbed_output.txt"),
        help="Output path inside the input folder (default: scrubbed_output.txt)",
    )
    parser.add_argument("--no-recursive", action="store_true", help="Only process direct children")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        output = write_scrubbed_output(
            args.folder,
            args.output,
            recursive=not args.no_recursive,
        )
    except (OSError, ExtractionError, FolderProcessingError, ResidualPIIError) as exc:
        print(f"DataScrub failed: {exc}", file=sys.stderr)
        return 1
    print(f"Scrubbed output written to {output.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
