<div align="center">

# DataScrub

### Privacy-first financial intelligence

**Extract locally · Sanitize sensitive identifiers · Analyze verified evidence**

![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Database-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Groq](https://img.shields.io/badge/Groq-LLM-F55036?style=flat-square)
![Privacy](https://img.shields.io/badge/Privacy-Local%20Processing-0F766E?style=flat-square)

[Overview](#overview) · [Architecture](#architecture) · [Quick Start](#quick-start) · [Testing](#dataset-and-testing) · [Research](#research-focus-and-limitations)

</div>

---

## Overview

DataScrub is an NLP-based privacy framework that locally extracts and sanitizes financial documents before sending verified, scrubbed information to a large language model (LLM) for budgeting analysis. The goal is to reduce sensitive information exposure while retaining useful financial context and numerical accuracy.

## Key Features

| Capability | Description |
| :--- | :--- |
| **Local extraction** | PDF, DOCX, CSV and TXT support; optional OCR for scanned PDFs. |
| **Context-aware redaction** | Deterministic detection rules, validators and typed placeholders. |
| **Dual-layer verification** | Independent residual scanner blocks content that fails privacy checks. |
| **Financial integrity** | Python-computed aggregates and numerical grounding checks. |
| **AI-assisted analysis** | Groq-powered budgeting insights and chat using sanitized evidence. |
| **Web application** | FastAPI frontend delivery and PostgreSQL storage of scrubbed data and safe metadata. |

## Architecture

```mermaid
flowchart TD
    A[Financial documents] --> B[Local text extraction]
    B --> C[Context-aware scrubbing]
    C --> D{Residual privacy check}
    D -->|Fail| E[Block processing]
    D -->|Pass| F[Sanitized evidence and financial aggregates]
    F --> G[Groq LLM]
    G --> H[Grounding and output validation]
    H --> I[Verified financial analysis]
    classDef privacy fill:#0f766e,color:#fff,stroke:#115e59
    classDef blocked fill:#b91c1c,color:#fff,stroke:#991b1b
    classDef ai fill:#1d4ed8,color:#fff,stroke:#1e40af
    class C,D privacy
    class E blocked
    class G,H ai
```

> [!IMPORTANT]
> Raw financial statements are processed locally. Only evidence that passes the residual privacy check is sent to Groq. This reduces exposure but does not guarantee complete anonymization.

## Technology Stack

Python 3.12+, FastAPI, PostgreSQL, Alembic, Groq (`openai/gpt-oss-20b`), HTML, CSS, JavaScript, optional Tesseract OCR and pytest.

## Quick Start

**Prerequisites:** Python 3.12+, Git and a running local PostgreSQL server. A Groq API key is needed for analysis and chat only.

### 1. Install dependencies (Windows)

Clone the repository and install dependencies:

```powershell
git clone https://github.com/humayun-mhk/DataScrub.git
cd DataScrub
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### 2. Configure PostgreSQL

Create a local PostgreSQL database using `psql -U postgres -d postgres`:

```sql
CREATE USER datascrub WITH PASSWORD 'datascrub';
CREATE DATABASE datascrub OWNER datascrub;
```

### 3. Configure environment

```powershell
Copy-Item .env.example .env
```

Set the following local development values (use a stronger password outside local demos):

```env
DATABASE_URL=postgresql+asyncpg://datascrub:datascrub@localhost:5432/datascrub
GROQ_API_KEY=your_groq_api_key
GROQ_MODEL=openai/gpt-oss-20b
```

### 4. Launch the application

```powershell
.\scripts\start.ps1
```

On Linux/macOS, activate the environment with `source .venv/bin/activate` and start with `sh scripts/start.sh`.

| Service | Address |
| :--- | :--- |
| Web application | [Open application](http://127.0.0.1:8000) |
| API documentation | [Swagger UI](http://127.0.0.1:8000/docs) |
| Health check | [Readiness endpoint](http://127.0.0.1:8000/health/ready) |

Local scrubbing works without a Groq API key; analysis and chat require one.

## Repository Structure

```text
DataScrub/
├── app/               # Application and processing logic
├── migrations/        # Database migrations
├── scripts/           # Startup and demo generation
├── tests/             # Automated tests
├── .env.example       # Configuration template
├── NOTES.md           # Design and evaluation notes
├── requirements.txt  # Python dependencies
└── README.md          # Project documentation
```

## Dataset and Testing

Generate synthetic financial statements and upload them through the web interface:

```powershell
python scripts/generate_demo_files.py .runtime-temp/demo-statements
python -m pytest -m "not integration"
```

For local scrubbing without Groq:

```powershell
python -m app.cli "C:\path\to\statements"
```

PostgreSQL integration tests require `TEST_DATABASE_URL`. See `NOTES.md` for design and LLM evaluation details.

## Research Focus and Limitations

The system can be evaluated against conventional rule-based redaction using precision, recall, F1-score, residual privacy leakage and financial numerical accuracy. These are proposed evaluation metrics, not reported experimental results.

OCR quality and unfamiliar identifier formats may affect detection. Names and merchants are intentionally retained, so the system does not guarantee complete anonymization. Duplicate or corrupted transaction rows may require manual review. Never commit real financial statements, credentials or API keys.

---

<div align="center">

**DataScrub · Responsible NLP & Financial Data Privacy**

BS Artificial Intelligence · NLP Semester Project · UET Mardan

[View repository](https://github.com/humayun-mhk/DataScrub)

</div>
