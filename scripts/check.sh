#!/usr/bin/env sh
set -eu
python -m ruff check app tests scripts migrations
python -m ruff format --check app tests scripts migrations
python -m mypy app
python -m pytest -m "not integration"
