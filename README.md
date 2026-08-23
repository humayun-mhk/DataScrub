# DataScrub

Locally extract and scrub PDF, DOCX, CSV, and TXT statements, then run grounded budgeting analysis with Groq. The FastAPI server also serves the vanilla HTML/CSS/JavaScript frontend.

## Requirements

- Python 3.12+
- A local PostgreSQL server (`psql` available)
- A Groq API key for analysis and chat
- Optional: local Tesseract for image-only PDF OCR

SQLite and Docker are not used.

## 1. Install dependencies

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

On macOS/Linux, activate with `source .venv/bin/activate` instead.

## 2. Create PostgreSQL database

```powershell
psql -U postgres -d postgres
```

Run inside `psql`:

```sql
CREATE USER datascrub WITH PASSWORD 'datascrub';
CREATE DATABASE datascrub OWNER datascrub;
\q
```

If the user already exists, run `ALTER USER datascrub WITH PASSWORD 'datascrub';` and create only the missing database.

## 3. Configure environment

```powershell
Copy-Item .env.example .env
```

On macOS/Linux, use `cp .env.example .env`. Set at least:

```env
DATABASE_URL=postgresql+asyncpg://datascrub:datascrub@localhost:5432/datascrub
GROQ_API_KEY=gsk_your_key_here
GROQ_MODEL=openai/gpt-oss-20b
```

Scrubbing works without a Groq key; analysis and chat do not. Restart the server after changing `.env`.

## 4. Run API and frontend

PowerShell:

```powershell
.\scripts\start.ps1
```

macOS/Linux:

```sh
sh scripts/start.sh
```

The script applies migrations and starts Uvicorn. Open:

- Frontend: <http://127.0.0.1:8000>
- API docs: <http://127.0.0.1:8000/docs>
- Readiness: <http://127.0.0.1:8000/health/ready>

Equivalent manual commands:

```powershell
python -m alembic upgrade head
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Demo and local CLI

Generate synthetic statements, then upload them in the frontend:

```powershell
python scripts/generate_demo_files.py .runtime-temp/demo-statements
```

Process any local folder into `scrubbed_output.txt` without Groq:

```powershell
python -m app.cli "C:\path\to\statements"
```

Never commit or share real statements. Tests and demos use synthetic data only.

## Checks

```powershell
.\scripts\check.ps1
```

For PostgreSQL integration tests:

```powershell
$env:TEST_DATABASE_URL="postgresql+asyncpg://datascrub:datascrub@localhost:5432/datascrub"
python -m pytest -m integration
```

## Approach and known limitations

Extraction uses local format-specific parsers and optional local Tesseract OCR; no raw statement is sent to an external service. A deterministic, context-aware scrubber uses typed placeholders, validators, and an independent fail-closed residual scanner before storage or any Groq request. PostgreSQL stores only safe metadata, scrubbed text, verified analysis, and bounded chat history, while Groq receives leak-checked evidence and Python-computed aggregates. Grounding checks reject unknown citations, unsupported numeric claims, invalid JSON, and PII-reconstruction requests. OCR accuracy depends on scan quality, identifier rules cannot guarantee coverage of every future format, names and merchants are intentionally preserved, and duplicate or corrupted transaction rows require manual review.

See [NOTES.md](NOTES.md) for design and LLM evaluation details.
