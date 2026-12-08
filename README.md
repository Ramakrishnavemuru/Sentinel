![Sentinel — CVE research, traced from question to evidence](docs/assets/banner.svg)

# Sentinel

Investigate CVEs with public vulnerability records, patch evidence and page-level citations from uploaded advisories.

**FastAPI · LangGraph · Weaviate · React · TypeScript**

[Workflow](#from-question-to-evidence) · [Run locally](#run-locally) · [API](docs/API.md) · [Verification](docs/VERIFICATION.md)

## From question to evidence

| Research task | Implemented behavior |
| --- | --- |
| Investigate a CVE or product | Bounded tool planning, NVD lookup, semantic retrieval and conservative version matching |
| Check remediation evidence | NVD/vendor references, OSV, GitHub Advisories and CISA KEV enrichment; unknown fixes remain unknown |
| Read an advisory PDF | Page extraction, optional OCR, passage indexing and citations linked to the uploaded document |
| Follow an investigation | Server-sent progress events, provider token streams when configured, and SQLite run history |

```mermaid
flowchart LR
  UI[React analyst workspace] --> API[FastAPI]
  API --> Agent[Bounded LangGraph investigation]
  Agent --> NVD[NVD and public advisory APIs]
  Agent --> Index[(Weaviate CVEs and PDF passages)]
  API --> PDF[PDF extraction and optional OCR]
  PDF --> Index
  Agent --> LLM[Groq or OpenAI or Anthropic]
  Agent --> Runs[(SQLite run history)]
  Agent --> Stream[SSE progress and cited report]
  Stream --> UI
```

The evaluator can request additional evidence within explicit tool, replan and time budgets. A missing provider key falls back to an evidence summary. Uploaded PDF text is treated as untrusted evidence; discrepancies with structured records are surfaced for review.

## Workspace

A live overview capture requires the Weaviate-backed API. Docker was not running on the inspection machine; no populated dashboard has been fabricated.

The interface includes an overview, AI analyst, CVE explorer, patch lookup, document library, run history and non-secret settings.

## Run locally

Use **Python 3.11**, **Node 22.12+**, Docker Compose and npm. Scanned PDFs additionally need Tesseract with English language data. Commands below start at the repository root.

```bash
docker compose up -d weaviate
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`; API docs are at `http://127.0.0.1:8000/docs`. The embedding model downloads on first use. Use **Ingest CVEs** to populate an initially empty index.

<details>
<summary>Configuration and container alternative</summary>

Set `LLM_PROVIDER` and its corresponding server-side key in `.env` for model planning and streaming. Groq is the default; OpenAI and Anthropic are also implemented. `NVD_API_KEY` is optional. Provider/model availability depends on your account.

`MAX_TOOL_CALLS`, `MAX_REPLANS` and `QUERY_TIMEOUT_SECONDS` bound investigation work. `RUN_DB_PATH`, `PDF_UPLOAD_DIR` and `PDF_COLLECTION` control local persistence. See [.env.example](.env.example) for the complete configuration.

`docker compose up --build` starts the supplied three-service stack at `http://localhost:3001`. Published ports bind to loopback. This container path is supplied by the project; see verification notes for what was actually exercised.

</details>

```bash
curl -N -X POST http://127.0.0.1:8000/query/stream \
  -H 'Content-Type: application/json' \
  -d '{"query":"Investigate CVE-2024-3094","top_k":3}'
```

## Engineering notes

- `app/agent/` holds planning, evidence evaluation, retries and report validation.
- `app/services/` separates NVD retrieval, patch evidence, vector storage, PDF processing and run persistence.
- `frontend/src/` contains the routed analyst interface; `tests/` covers provider streams, budgets, version matching and PDF processing.

The API has no user authentication. Keep it on loopback. Patch labels and version matches require source review before remediation; retrieval and language-model summaries cannot establish that a system is safe. Local secrets, uploaded documents and run databases are excluded from publishing.

See [verification and known dependency advisories](docs/VERIFICATION.md). No root license file was supplied; no new license has been assigned.
