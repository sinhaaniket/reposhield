# RepoShield

**Agentic Repository Security & Dependency Auditor**

RepoShield accepts a public GitHub repository URL, clones it safely, analyzes its structure and dependencies, runs deterministic security scanners inside **isolated, network-disabled Docker containers**, enriches and validates findings using **RAG + an RDF/OWL knowledge graph + Google Gemini**, persists audit records in **MongoDB Atlas**, and produces downloadable **Markdown, JSON, and HTML** security audit reports.

> **Design Principle:** Deterministic security scanners are the source of truth. LLMs provide contextual explanations, prioritization support, and grounded remediation guidance — never replacing or silently discarding scanner evidence. Any LLM-only observation is tagged separately as `ai_suggested`.

---

## Highlights

- **LangGraph Orchestration (`StateGraph`):** Explicit nodes, parallel fan-out/fan-in for security and dependency scanning, and conditional routing for invalid URLs, clone failures, partial scan completion, and empty findings.
- **Real MCP Server & Client:** Dedicated server built with the official **MCP Python SDK** exposing **10 validated tools** over stdio JSON-RPC, invoked through a real MCP client inside LangGraph.
- **Hardened Container Isolation:** All 5 scanners (**Semgrep**, **Gitleaks**, **OSV-Scanner**, **Trivy**, **Syft**) execute in ephemeral Docker containers with `--network=none`, `--read-only` root filesystem, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=256`, CPU/memory caps, and read-only target mounts.
- **Offline Vulnerability Databases:** Trivy and OSV-Scanner databases are refreshed outside scan containers into native Linux Docker named volumes (`reposhield_trivy_cache`, `reposhield_osv_cache`) so untrusted-repo scans run fast with zero network egress.
- **RAG + Knowledge Graph:** Curated OWASP/CWE corpus indexed in **ChromaDB** with **Sentence Transformers** (two embedding models compared), paired with an **RDFLib OWL-compatible ontology** serialized in Turtle (`.ttl`).
- **Evaluation & Regression Harness:** 32 curated golden test cases measuring Precision, Recall, F1, False Positive Rate, vulnerability/dependency accuracy, tool success rate, RAG retrieval quality, and groundedness of LLM explanations — wired into **GitHub Actions**.

---

## System Architecture

```mermaid
flowchart TD
    User["User / API Client"] -->|"POST /api/audits"| API["FastAPI Backend"]
    API --> LG["LangGraph StateGraph"]

    subgraph LG["Multi-Agent Audit Workflow"]
        V["validate_repository"] --> C["clone_repository"]
        C --> A["analyze_repository (Agent 1)"]
        A --> SBOM["generate_sbom"]
        SBOM --> SEC["security_scan (Agent 2)"]
        SBOM --> DEP["dependency_scan (Agent 3)"]
        SEC --> N["normalize_findings"]
        DEP --> N
        N --> RAG["retrieve_security_knowledge"]
        RAG --> VAL["validate_findings (Agent 4)"]
        VAL --> RISK["calculate_risk + OWL ontology"]
        RISK --> REP["generate_report (Agent 5)"]
        REP --> SAVE["save_results"]
    end

    LG -->|"stdio JSON-RPC"| MCPC["MCP Client"]
    MCPC --> MCPS["RepoShield MCP Server (10 tools)"]
    MCPS --> DOCKER["Isolated Docker Containers (--network=none)"]
    DOCKER --> S1["Semgrep"] & S2["Gitleaks"] & S3["OSV-Scanner"] & S4["Trivy"] & S5["Syft"]

    RAG --> CHROMA["ChromaDB + Sentence Transformers"]
    RISK --> RDF["RDFLib Turtle (.ttl)"]
    A & VAL & REP --> GEM["Google Gemini (google-genai)"]
    SAVE --> MONGO["MongoDB Atlas"]
```

Detailed architectural notes, failure taxonomy, and security controls are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md).

---

## Technology Stack

| Layer | Technologies |
|-------|-------------|
| Backend & API | Python 3.12, FastAPI, Uvicorn, Pydantic v2, `pydantic-settings` |
| Agent Orchestration | **LangGraph** (`StateGraph`, conditional edges, parallel branches) |
| Tool Integration | **Official MCP Python SDK** (`FastMCP` stdio server + `ClientSession`) |
| LLM | **Google Gemini** via official `google-genai` SDK (configurable via `GEMINI_MODEL`) |
| Security Scanners | Semgrep (SAST), Gitleaks (secrets), OSV-Scanner (deps), Trivy (vuln/misconfig/secret), Syft (CycloneDX SBOM) |
| RAG & Embeddings | ChromaDB, Sentence Transformers (`all-MiniLM-L6-v2` & `BAAI/bge-small-en-v1.5`) |
| Ontology / KG | RDFLib (OWL-compatible schema, Turtle `.ttl`, SPARQL query helpers) |
| Database | MongoDB Atlas (`pymongo`) with optional local MongoDB Compose profile |
| Testing & CI | Pytest, Ruff, GitHub Actions (`ci.yml`, `evaluation.yml`), Docker / Docker Compose |

---

## Multi-Agent Responsibilities

| Agent | Module | Role |
|-------|--------|------|
| **Repository Analysis Agent** | `backend/app/agents/repository_agent.py` | Inventories files, languages, frameworks, manifests/lockfiles, config files, entry points, and modules into a validated `RepositoryAnalysis`. |
| **Security Analysis Agent** | `backend/app/agents/security_agent.py` | Executes Semgrep (SAST) and Gitleaks (redacted secret detection) via MCP. Keeps any LLM-only finding flagged separately as `ai_suggested`. |
| **Dependency Analysis Agent** | `backend/app/agents/dependency_agent.py` | Generates a CycloneDX SBOM with Syft and executes OSV-Scanner + Trivy via MCP, capturing package, version, range, CVE/GHSA, fixed version, and direct/transitive classification. |
| **Vulnerability Validation Agent** | `backend/app/agents/validation_agent.py` | Deduplicates cross-scanner findings by fingerprint, checks test/code-path relevance, assigns confidence scores, attaches cited RAG context + Gemini explanations, and flags uncertain items for human review without discarding scanner evidence. |
| **Report Generation Agent** | `backend/app/agents/report_agent.py` | Computes deterministic risk score (`0–100`), writes executive summary & prioritized remediations, and saves Markdown, JSON, and HTML reports. |

### Conditional Workflow Routing
- Invalid GitHub URL / SSRF rejection or clone failure → routes directly to `generate_report → save_results → END`.
- Partial scanner unavailability/failure → recorded as warning and sets audit status to `partial` without aborting the pipeline.
- Empty findings → skips `retrieve_security_knowledge` and still generates a complete `0.0 / 100` report.

---

## MCP Server Tool Contracts

Implemented in [`backend/app/mcp/server.py`](backend/app/mcp/server.py) and consumed via [`backend/app/mcp/client.py`](backend/app/mcp/client.py):

| # | Tool | Purpose |
|---|------|---------|
| 1 | `clone_repository(repo_url)` | Validates public GitHub HTTPS URL (anti-SSRF) and shallow-clones with hooks/symlinks disabled |
| 2 | `inspect_repository(workspace_path)` | Builds structured `RepositoryAnalysis` inventory |
| 3 | `discover_dependencies(workspace_path)` | Finds dependency manifests and lockfiles across ecosystems |
| 4 | `run_semgrep(workspace_path)` | Runs Semgrep SAST using [`scanners/semgrep/rules.yml`](scanners/semgrep/rules.yml) |
| 5 | `run_gitleaks(workspace_path)` | Runs Gitleaks with `--redact` so raw secrets are never returned |
| 6 | `run_osv_scanner(workspace_path)` | Scans manifests/lockfiles against offline OSV vulnerability databases |
| 7 | `run_trivy(workspace_path)` | Scans for vulnerabilities, IaC/config misconfigurations, and secrets |
| 8 | `generate_sbom(workspace_path)` | Generates CycloneDX JSON SBOM via Syft |
| 9 | `retrieve_vulnerability_information(package_name, version, ecosystem="")` | Queries public OSV API for authoritative advisory metadata |
| 10 | `generate_security_report(findings)` | Produces structured Markdown/JSON summary from normalized findings |

Every tool enforces Pydantic validation, least-privilege workspace-root path containment, `stdin=subprocess.DEVNULL` (preventing MCP stdio pipe deadlocks), execution timeouts, bounded retries, secret redaction, and structured JSON logging.

---

## Knowledge Representation: Ontology vs. RAG vs. Prompt

| Layer | Technology | What Belongs Here | Why |
|-------|------------|-------------------|-----|
| **Ontology** | RDFLib (OWL / Turtle `.ttl`) | Stable entities (`Repository`, `Module`, `File`, `Package`, `Vulnerability`, `CVE`, `CWE`, `SecurityFinding`, `DependencyRelationship`) & relationships (`containsModule`, `containsFile`, `dependsOn`, `hasVulnerability`, `belongsTo`, `affectsFile`, `affectsPackage`) | Exact relational lineage and deterministic SPARQL querying |
| **RAG Index** | ChromaDB + Sentence Transformers | Curated OWASP Cheat Sheets, CWE mitigation guides, and remediation playbooks (`source`, `title`, `category`, `cwe_id`, `ecosystem`) | Semantic retrieval over rich prose with verifiable source citations |
| **Prompt Context** | Runtime Gemini prompts | Task instructions, scanner evidence, matched RAG excerpts, JSON output constraints | Short-lived, grounded directly in tool outputs |

---

## Benchmark & Evaluation Results

Evaluated across **32 curated golden test cases** (vulnerable code, safe baselines, synthetic secret leaks, vulnerable dependencies, and false-positive traps) running **all 5 scanners inside isolated `--network=none` Docker containers** ([`reports/evaluation/docker_baseline.json`](reports/evaluation/docker_baseline.json)):

| Metric | Result |
|--------|--------|
| Cases Evaluated | **32 / 32** (`0` skipped) |
| Tool Execution Success Rate | **100.0%** (`all 5 scanners`) |
| Precision | **1.0000** (100.0%) |
| Recall | **0.9474** (94.7%) |
| F1 Score | **0.9730** (97.3%) |
| False Positive Rate | **0.0000** (0.0%) |
| Overall Accuracy | **0.9688** (96.9%) |
| Vulnerability Detection Accuracy | **0.9615** (96.2%) |
| Dependency Detection Accuracy | **1.0000** (100.0%) |

*Note on the single false negative (`secret_02_aws_access_key`):* it uses AWS's official documentation example key (`AKIAIOSFODNN7EXAMPLE`), which Gitleaks intentionally allowlists as a non-secret placeholder.

### RAG Embedding Comparison

Benchmarked across 10 targeted CWE queries against the curated 10-document / 23-chunk OWASP & CWE corpus in ChromaDB ([`reports/evaluation/rag_embedding_comparison.json`](reports/evaluation/rag_embedding_comparison.json)):

| Embedding Model | Chunks | Hit@3 | MRR | Rank 1 Hits |
|-----------------|--------|-------|-----|-------------|
| `sentence-transformers/all-MiniLM-L6-v2` *(default)* | `23` | **1.0000** | **1.0000** | `10 / 10` |
| `BAAI/bge-small-en-v1.5` | `23` | **1.0000** | **1.0000** | `10 / 10` |

Both models tied at rank-1 retrieval across all 10 queries on this focused corpus, so `all-MiniLM-L6-v2` is kept as the default for its smaller footprint and faster CPU inference.

Sample real-scanner audit reports are available in [`reports/samples/`](reports/samples/).

---

## Quickstart

### Prerequisites
- Python **3.11+** (3.12 recommended)
- **Git**
- **Docker Desktop** (or Docker Engine on Linux)
- **Google Gemini API key** ([Google AI Studio](https://aistudio.google.com/apikey))
- **MongoDB Atlas URI** *(or optional local MongoDB via Docker Compose)*

### 1. Install Dependencies
```powershell
git clone https://github.com/sinhaaniket/reposhield.git
cd reposhield

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\pip.exe install torch --index-url https://download.pytorch.org/whl/cpu
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### 2. Configure Environment
Copy `.env.example` to `.env` and fill in your credentials (**never commit `.env`**):
```env
GEMINI_API_KEY=your_gemini_api_key
GEMINI_MODEL=gemini-3.5-flash-lite
MONGODB_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority
SCANNER_RUNNER_MODE=docker
```

*(Optional local MongoDB instead of Atlas:)*
```powershell
docker compose -f docker/docker-compose.yml --profile local-mongo up -d
```

### 3. Pull Scanner Images & Pre-Warm Offline Vulnerability DBs
```powershell
docker pull semgrep/semgrep:latest
docker pull zricethezav/gitleaks:latest
docker pull ghcr.io/google/osv-scanner:latest
docker pull aquasec/trivy:latest
docker pull anchore/syft:latest

.\.venv\Scripts\python.exe scripts\refresh_scanner_dbs.py
```
This populates native Linux Docker named volumes (`reposhield_trivy_cache` and `reposhield_osv_cache`), keeping scans fast on Windows Docker Desktop while enforcing `--network=none`.

### 4. Start the API
```powershell
.\.venv\Scripts\uvicorn.exe app.main:app --app-dir backend --reload
```
Open interactive docs at `http://127.0.0.1:8000/docs`.

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/health` | Backend, MongoDB, Gemini config, Docker isolation settings, and per-scanner availability |
| `POST` | `/api/audits` | Submit `{ "repository_url": "https://github.com/OWNER/REPO" }` → returns `audit_id` and `status` |
| `GET` | `/api/audits/{audit_id}` | Full audit metadata, repo analysis, SBOM summary, findings, risk score, scanner statuses, ontology path, and trace events |
| `GET` | `/api/audits/{audit_id}/report?format=markdown\|json\|html` | Retrieve generated audit report |

Generated reports are also saved under `reports/audits/`, and ontology Turtle files under `data/ontology/`.

---

## Testing & Evaluation

```powershell
# Generate the 32 golden dataset fixtures
.\.venv\Scripts\python.exe scripts\generate_golden_dataset.py

# Run lint
.\.venv\Scripts\ruff.exe check backend scripts

# Run unit + integration tests (real MCP stdio + Docker scanner tests)
.\.venv\Scripts\pytest.exe backend/tests/unit backend/tests/integration

# Run the full 32-case evaluation harness & compare against baseline
.\.venv\Scripts\python.exe scripts\run_evaluation.py `
  --output reports/evaluation/latest.json `
  --baseline reports/evaluation/docker_baseline.json

# Optional: also compare 2 Sentence Transformers embedding configs
.\.venv\Scripts\python.exe scripts\run_evaluation.py --with-rag --output reports/evaluation/latest_rag.json
```

---

## Project Structure

```text
reposhield/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI routes (/api/health, /api/audits)
│   │   ├── agents/         # 5 specialized LangGraph agent modules
│   │   ├── graph/          # AuditState & StateGraph workflow orchestration
│   │   ├── mcp/            # Official MCP SDK server (10 tools) & stdio client
│   │   ├── models/         # Typed Pydantic domain & API schemas
│   │   ├── rag/            # Chunking, Sentence Transformers, ChromaDB pipeline
│   │   ├── ontology/       # RDFLib OWL-compatible graph & Turtle serializer
│   │   ├── evaluation/     # Golden harness, metrics, LLM eval, regression checks
│   │   ├── database/       # MongoDB Atlas repository layer
│   │   ├── services/       # Security guards, Gemini SDK wrapper, report renderer
│   │   ├── tools/          # Repo inspector, OSV lookup, Docker/local scanner adapters
│   │   ├── config/         # Settings & secret-redacting structured JSON logger
│   │   └── main.py         # FastAPI app entrypoint
│   └── tests/
│       ├── unit/
│       ├── integration/
│       └── evaluation/
├── scanners/semgrep/       # Local Semgrep ruleset (mounted read-only)
├── knowledge_base/documents/ # Curated OWASP / CWE / remediation Markdown docs
├── datasets/golden/        # Golden manifest (fixtures generated by script)
├── reports/
│   ├── evaluation/         # Baseline JSON metrics
│   └── samples/            # Sample real-scanner reports (md, html, json)
├── scripts/                # Golden generator, DB refresh, eval runner, sample script
├── docker/                 # Dockerfile & docker-compose.yml
├── docs/                   # ARCHITECTURE.md & DEVELOPMENT_PLAN.md
└── .github/workflows/      # ci.yml & evaluation.yml
```

---

## Security Controls for Auditing Untrusted Repositories

- Strict GitHub HTTPS URL allowlist with DNS resolution blocking private, loopback, link-local, multicast, and reserved IPs (anti-SSRF).
- Workspace-root path canonicalization rejecting `..` traversal and symlink escapes.
- Git clone uses `--depth 1 --no-tags --single-branch`, `core.hooksPath=/dev/null`, `core.symlinks=false`, `protocol.file.allow=never`, and minimal stripped env vars.
- No secrets (`GEMINI_API_KEY`, `MONGODB_URI`, `GITHUB_TOKEN`) are passed into git or scanner containers; structured logs automatically redact sensitive keys and tokens.
- Request body size limit, repository size limit, per-scanner timeouts, and automatic temporary workspace cleanup.

---

## Known Limitations

- **Offline DB freshness:** In `docker` mode (`--network=none`), run `scripts/refresh_scanner_dbs.py` periodically to refresh local Trivy and OSV-Scanner databases.
- **No-Docker fallback:** `SCANNER_RUNNER_MODE=local` works for Linux/WSL/GitHub Actions; on native Windows, Semgrep cleanly reports `unavailable`.
- **PDF export:** Markdown, JSON, and HTML reports are generated natively; browser Print → Save as PDF covers PDF export.
- **Synchronous audit execution:** `POST /api/audits` currently completes inline; scaling to high concurrency would introduce a background task queue (e.g., Celery/ARQ).

---

## License

Built for educational and portfolio demonstration of agentic security auditing with LangGraph, MCP, RAG, RDF/OWL, and deterministic security tooling.
