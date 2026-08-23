$ErrorActionPreference = "Stop"
python -m ruff check app tests scripts migrations
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python -m ruff format --check app tests scripts migrations
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python -m mypy app --no-incremental
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python -m pytest -m "not integration"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
