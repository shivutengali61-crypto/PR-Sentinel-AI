# PR Sentinel AI

### AI-Powered GitHub Pull Request Security & Code Review Platform

PR Sentinel AI analyzes GitHub pull requests and source snippets using an extensible SAST rule engine, non-executing Python AST & intraprocedural taint analysis, and prompt-hardened Gemini AI reasoning — backed by FastAPI, SQLAlchemy/PostgreSQL, Alembic migrations, and a Next.js TypeScript dashboard.

## Core Capabilities

- **Extensible SAST Rule Registry** — Preserves all baseline rules (`SEC001`–`SEC010`, `QUAL001`–`QUAL002`) and adds `SEC011`–`SEC020` and `QUAL003`–`QUAL004` (24 total) with CWE/OWASP mappings, inline `# nosec` / `// pr-sentinel: ignore` suppression, test-file dampening, deduplication, and `0–10` risk scoring.
- **Python AST Security Analyzer** (`AST001`–`AST008`) — Safe `ast.parse()` inspection with import alias resolution, multiline call detection, and YAML `SafeLoader` awareness. Never executes analyzed code.
- **Lightweight Taint Analyzer** (`TAINT001`–`TAINT005`) — Intraprocedural source-to-sink tracking (SQL, OS command, eval/exec, filesystem path, SSRF) with sanitizer clearing (`shlex.quote`, `int`, `os.path.basename`, `html.escape`, etc.) and full data-flow trace paths.
- **Multi-Provider AI Review Engine** — Supports Gemini (`x-goog-api-key` header) and OpenAI-compatible endpoints (OpenAI, Ollama, vLLM, Groq, OpenRouter) via `LLM_PROVIDER=auto|gemini|openai_compatible`, with nonce-delimited prompt-injection defense, self-test benchmark endpoint, outbound credential redaction, token/cost estimation, Pydantic-validated JSON output, exponential backoff on 429/5xx, and graceful degradation when unavailable.
- **Advisory Policy Engine & Review Publisher** — Evaluates completed reviews against configurable per-repository thresholds (`max_critical`, `max_high`, `min_security_score`, `flag_prompt_injection`, `require_tests_for_sensitive_changes`) and builds diff-validated advisory `COMMENT` drafts with CWE/OWASP metadata and suggested regression tests. Never auto-approves or merges PRs.
- **Secure GitHub Integration & Async Job Queue** — Repository metadata, paginated PR retrieval and diff fetching, rate-limit header tracking, retries, HMAC-SHA256 webhook signature verification (`X-Hub-Signature-256`), `X-GitHub-Delivery` duplicate event prevention, and a persisted `ReviewJob` queue with bounded retries.
- **Persistence, Observability & Auth** — SQLAlchemy 2.0 ORM with Alembic migrations (PostgreSQL primary, SQLite zero-infra fallback), bcrypt password hashing, JWT authentication, audit logging, Prometheus metrics (`/api/metrics`), strict CORS allowlists, security headers, and sliding-window rate limiting.
- **Full-Stack Dashboard** — Next.js 15, React 19, TypeScript, Tailwind CSS, and Lucide icons with landing page, auth, overview dashboard, repository management, live PR reviewer & direct code scanner, review details, findings explorer & triage, analytics, and settings/rule registry.

## Architecture

```mermaid
flowchart LR
    GH["GitHub PRs & Webhooks"] --> API["FastAPI Backend"]
    UI["Next.js 15 Dashboard"] --> API
    API --> SAST["SAST + AST + Taint Analyzers"]
    API --> LLM["Gemini / OpenAI-Compatible AI"]
    API --> POL["Advisory Policy Engine"]
    API --> Q["ReviewJob Queue"]
    API --> DB["SQLAlchemy (SQLite / PostgreSQL)"]
    API --> PUB["Advisory Comment Publisher"]
```

```
PR-Sentinel-AI/
├── backend/
│   ├── main.py                       # FastAPI entrypoint, middleware, lifespan
│   ├── alembic/                      # Database migrations
│   ├── app/
│   │   ├── api/
│   │   │   ├── routes.py             # REST endpoints, metrics & verified webhooks
│   │   │   └── schemas.py            # Pydantic request validation schemas
│   │   ├── core/
│   │   │   ├── config.py             # Environment-driven configuration
│   │   │   └── security.py           # bcrypt, JWT, rate limiter, security headers
│   │   ├── db/
│   │   │   ├── database.py           # SQLAlchemy engine/session/health probe
│   │   │   ├── models.py             # User, Repo, Review, Finding, Job, AI, Audit
│   │   │   └── repository.py         # Persistence & audit helpers
│   │   └── services/
│   │       ├── diff_analyzer.py      # Unified Git patch & line-number parser
│   │       ├── rule_registry.py      # Extensible registry, CWE/OWASP, risk scoring
│   │       ├── rule_engine.py        # SEC001-SEC020, QUAL001-QUAL004
│   │       ├── ast_analyzer.py       # Python AST analyzer (AST001-AST008)
│   │       ├── taint_analyzer.py     # Lightweight taint analyzer (TAINT001-TAINT005)
│   │       ├── ai_review_service.py  # Gemini & OpenAI-compatible AI + prompt defense
│   │       ├── policy_engine.py      # Configurable advisory security policies
│   │       ├── publisher_service.py  # Standard schema & diff-validated COMMENT drafts
│   │       ├── job_queue.py          # Async webhook review job queue
│   │       ├── github_service.py     # GitHub REST client & webhook HMAC verification
│   │       └── review_service.py     # Full multi-stage review orchestrator
│   └── tests/                        # Unit, rule, AST/taint, AI, GitHub, API tests
├── frontend/                         # Next.js 15 + React 19 + TypeScript + Tailwind UI
├── Dockerfile.backend                # Non-root Python 3.12 backend container
├── Dockerfile.frontend               # Multi-stage non-root Next.js standalone container
├── docker-compose.yml                # PostgreSQL 16 + backend + frontend stack
├── .github/workflows/ci.yml          # Automated backend + frontend CI pipeline
├── alembic.ini
├── pyproject.toml
├── requirements.txt
└── .env.example
```

## Security Rule Coverage

| Range | Category | Highlights |
|---|---|---|
| `SEC001`–`SEC010` | Security (Preserved Baseline) | Hardcoded secrets, `eval`/`exec`, SQLi, path traversal, insecure deserialization, SSRF, command injection, `mktemp`, `verify=False`, MD5/SHA-1 |
| `SEC011`–`SEC020` | Security (Expanded) | XSS sinks, XXE, insecure JWT (`none`/unverified), weak PRNG for tokens, wildcard CORS, known provider tokens (masked), world-writable perms, debug mode, SSTI, secrets in logs |
| `QUAL001`–`QUAL004` | Code Quality | Debug prints, empty `except: pass`, TODO/FIXME markers, mutable default arguments |
| `AST001`–`AST008` | Python AST | Aliased dynamic exec, shell commands, unsafe `yaml.load`, dynamic SQL AST, mutable defaults, broad empty except, multiline `verify=False`, prod `assert` |
| `TAINT001`–`TAINT005` | Taint Flow | Source-to-sink tracking for SQL, OS command, eval/exec, path operations, and SSRF with sanitizer clearing |

## Windows 11 Local Hosting (`D:\PR-Sentinel-AI`)

### Start Locally (Recommended)

Open PowerShell inside `D:\PR-Sentinel-AI` and run:

```powershell
# One-time if PowerShell blocks local scripts:
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

# Start FastAPI backend + Next.js frontend
.\start.ps1
```

Optional flags:

```powershell
.\start.ps1 -OpenBrowser   # Launch the dashboard in your default browser once ready
.\start.ps1 -NoFrontend    # Start only the FastAPI backend
.\start.ps1 -SkipInstall   # Skip pip/npm dependency checks after first setup
.\start.ps1 -NoReload      # Run Uvicorn without auto-reload
```

`start.ps1` automatically creates `.venv`, installs dependencies if missing, generates a local `.env` (with a random `JWT_SECRET_KEY`) and `frontend\.env.local`, runs Alembic migrations against SQLite (`pr_sentinel.db`), starts both servers in the background, verifies `/api/health`, and writes PIDs/logs to `.runtime\`.

### Local URLs

- **Frontend Dashboard:** `http://localhost:3000`
- **Backend API:** `http://127.0.0.1:8000`
- **Health Check:** `http://127.0.0.1:8000/api/health`
- **OpenAPI Docs:** `http://127.0.0.1:8000/docs`

### Stop Locally

```powershell
.\stop.ps1
```

If you started the servers manually in separate terminals, press `Ctrl + C` in each terminal window. To check if a port is still held on Windows:

```powershell
Get-NetTCPConnection -LocalPort 8000,3000 -State Listen
```

## Local Development Setup (Manual / Cross-Platform)

### 1. Configure Environment

```bash
cp .env.example .env
# Edit .env with your own JWT_SECRET_KEY (and optional GITHUB_TOKEN, GEMINI_API_KEY, GITHUB_WEBHOOK_SECRET)
# SQLite (sqlite:///./pr_sentinel.db) is configured by default; switch to PostgreSQL for production.
```

### 2. Backend (FastAPI)

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

alembic upgrade head
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`

### 3. Frontend (Next.js)

```bash
cd frontend
cp .env.example .env.local
npm install
npm run dev
```

Dashboard URL: `http://localhost:3000`

### 4. Run Tests & Checks

```bash
# Backend
pytest -v
ruff check backend

# Frontend
cd frontend && npm run typecheck && npm run build
```

## Docker Compose Deployment (PostgreSQL + Backend + Frontend)

```bash
cp .env.example .env
# Set strong POSTGRES_PASSWORD and JWT_SECRET_KEY in .env
docker compose up --build -d
```

- Frontend: `http://localhost:3000`
- Backend API: `http://localhost:8000`
- Health check: `http://localhost:8000/api/health`

## Key API Endpoints

- `GET /api/health` — Service health, DB connectivity, rule count, AI status
- `GET /api/info` — Platform capabilities and version metadata
- `POST /api/review` — Fetch & analyze a GitHub PR (`owner`, `repo`, `pull_number`, optional `include_ai`)
- `POST /api/scan` — Direct static + AST + taint (+ optional AI) scan on submitted code
- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me` — Authentication
- `GET /api/rules`, `PATCH /api/rules/{rule_id}` — Rule registry listing and auth-gated toggle
- `GET /api/repositories`, `POST /api/repositories`, `DELETE /api/repositories/{id}` — Repo management
- `PATCH /api/repositories/{repo_id}/policy` — Update per-repository advisory policy thresholds
- `GET /api/repositories/{owner}/{repo}/pulls` — Live GitHub PR list
- `GET /api/reviews`, `GET /api/reviews/{id}`, `DELETE /api/reviews/{id}` — Review history & details
- `GET /api/reviews/{review_id}/export` — Export standardized findings and advisory review draft
- `POST /api/reviews/{review_id}/publish` — Publish an advisory `COMMENT` review to GitHub (never auto-approves)
- `GET /api/findings`, `GET /api/findings/{id}`, `PATCH /api/findings/{id}` — Findings explorer & triage
- `GET /api/analytics` — Real aggregated security metrics and queue summary
- `GET /api/metrics` — Prometheus-compatible text metrics
- `GET /api/policies/default` — Default advisory policy configuration
- `POST /api/security/prompt-injection-test` — Run built-in prompt-injection self-test benchmark
- `GET /api/jobs`, `POST /api/jobs/{job_id}/run` — Inspect and execute queued webhook review jobs
- `GET /api/settings/status` — Safe non-secret configuration diagnostics
- `GET /api/audit-logs` — Authenticated audit log view
- `POST /api/webhooks/github` — HMAC-SHA256 verified webhook receiver with duplicate delivery prevention

## Security Principles & Human Authority

- Never execute untrusted pull request source code during analysis.
- Never commit `.env` files, API keys, webhook secrets, or database credentials.
- Pass Gemini credentials strictly via `x-goog-api-key` header and redact known secret signatures outbound.
- Wrap all untrusted PR content inside randomized nonce delimiters to resist prompt injection.
- `AUTO_POST_GITHUB_COMMENTS` defaults to `false`; human reviewers retain final merge and review-publishing authority.
