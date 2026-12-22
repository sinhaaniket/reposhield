# RepoShield Architecture

## 1. Overview

RepoShield is an agentic repository security and dependency auditing platform built with **FastAPI**, **LangGraph**, **MCP (official Python SDK)**, **Google Gemini (`google-genai`)**, **ChromaDB + Sentence Transformers**, **RDFLib (OWL-compatible ontology)**, and **MongoDB Atlas**.

Core architectural principle: **deterministic security scanners are the source of truth for findings**. The LLM provides contextual explanations, prioritization support, cross-scanner reasoning, and remediation narratives. Any LLM-only observation is tagged separately as `ai_suggested` and never silently replaces or discards deterministic scanner evidence.

---

## 2. System Architecture Diagram

```mermaid
flowchart TD
    User["User / Client"] -->|"POST /api/audits"| API["FastAPI Backend"]
    API -->|"Invoke StateGraph"| LG["LangGraph Orchestrator"]

    subgraph LG["LangGraph Multi-Agent Workflow"]
        V["validate_repository"] --> C["clone_repository"]
        C --> A["analyze_repository (Agent 1)"]
        A --> SBOM["generate_sbom"]
        SBOM --> SEC["security_scan (Agent 2: Semgrep + Gitleaks)"]
        SBOM --> DEP["dependency_scan (Agent 3: OSV + Trivy)"]
        SEC --> N["normalize_findings"]
        DEP --> N
        N --> RAG["retrieve_security_knowledge (RAG + Ontology)"]
        RAG --> VAL["validate_findings (Agent 4)"]
        VAL --> RISK["calculate_risk"]
        RISK --> REP["generate_report (Agent 5)"]
        REP --> SAVE["save_results"]
    end

    LG -->|"stdio JSON-RPC"| MCPC["MCP Client"]
    MCPC -->|"Tool calls"| MCPS["RepoShield MCP Server (10 tools)"]

    MCPS --> SC1["Semgrep"]
    MCPS --> SC2["Gitleaks"]
    MCPS --> SC3["OSV-Scanner"]
    MCPS --> SC4["Trivy"]
    MCPS --> SC5["Syft"]
    MCPS --> GIT["Git (shallow, hooks disabled)"]

    RAG --> CHROMA["ChromaDB Vector Store"]
    RAG --> RDF["RDFLib Knowledge Graph (Turtle)"]
    A & SEC & DEP & VAL & REP --> GEM["Google Gemini (google-genai)"]
    SAVE --> MONGO["MongoDB Atlas"]
```

---

## 3. Execution Modes (Hardened Docker Isolated vs. Local Fallback)

Scanners execute via a **pluggable runner architecture**, defaulting to isolated Docker containers:

| Mode | Environment | Isolation Controls | Semgrep Support |
|------|-------------|--------------------|-----------------|
| `docker` (default) | Docker Desktop / Linux / Cloud | `--network=none`, `--read-only` root FS + `--tmpfs /tmp`, `--read-only` target & rules mounts, `--cpus`, `--memory`, `--pids-limit=256`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, pre-warmed offline Trivy & OSV DBs | Full isolated container support using mounted `scanners/semgrep/rules.yml` |
| `local` (CI/fallback) | Linux / WSL / native Windows | `shell=False`, `stdin=subprocess.DEVNULL`, hooks disabled, stripped env vars, path containment, timeouts, repo size cap, cleanup | Full on Linux/WSL/GitHub Actions; reports `unavailable` on native Windows |

Scanner execution is completely independent of Gemini API availability. If `GEMINI_API_KEY` is missing or rate-limited, scans, normalization, SBOM, ontology export, risk calculation, and report generation still complete deterministically.

---

## 4. LangGraph Nodes, State, and Conditional Edges

### Strongly Typed State (`AuditState`)
Pydantic/TypedDict state carrying:
- `audit_id`, `repository_url`, `status`, `workspace_path`
- `repository_analysis` (`RepositoryAnalysis`)
- `sbom` (`SBOMSummary`)
- `security_findings`, `dependency_findings`, `normalized_findings`
- `retrieved_knowledge` (sourced RAG chunks)
- `ontology_turtle_path` / ontology stats
- `validated_findings` (`list[ValidatedFinding]`)
- `risk_summary` (`RiskSummary`)
- `scanner_statuses` (`dict[str, ScannerExecutionResult]`)
- `errors`, `warnings`, `trace_events`
- `report` (`AuditReport`)

### Conditional Edges
1. **After `validate_repository`**:
   - Valid GitHub HTTPS URL & SSRF check passed -> `clone_repository`
   - Invalid URL / blocked IP -> `generate_report` (error report) -> `save_results` -> `END`
2. **After `clone_repository`**:
   - Clone succeeded -> `analyze_repository`
   - Clone failed / size limit exceeded -> `generate_report` -> `save_results` -> `END`
3. **After parallel `security_scan` & `dependency_scan`**:
   - All or partial scanners succeeded -> `normalize_findings` (partial failures recorded as warnings, never fatal unless everything fails before reporting)
   - No findings discovered -> still runs `validate_findings` (marks clean state) and `calculate_risk` (score 0) so safe repos get complete audit reports
4. **After `normalize_findings`**:
   - Findings exist -> `retrieve_security_knowledge` -> `validate_findings`
   - Empty findings -> skip RAG lookup -> `validate_findings`
5. **After `validate_findings`**:
   - Success or partial LLM failure -> `calculate_risk` -> `generate_report` -> `save_results` -> `END`

---

## 5. Multi-Agent Responsibilities

| Agent | Module | Deterministic Input | Structured Output |
|-------|--------|---------------------|-------------------|
| Repository Analysis Agent | `app/agents/repository_agent.py` | MCP `inspect_repository`, `discover_dependencies` | `RepositoryAnalysis` |
| Security Analysis Agent | `app/agents/security_agent.py` | MCP `run_semgrep`, `run_gitleaks`, RAG context | `list[NormalizedFinding]` + explanations (`ai_suggested` kept separate) |
| Dependency Analysis Agent | `app/agents/dependency_agent.py` | MCP `discover_dependencies`, `run_osv_scanner`, `run_trivy`, `generate_sbom`, `retrieve_vulnerability_information` | `list[NormalizedFinding]` + `SBOMSummary` |
| Vulnerability Validation Agent | `app/agents/validation_agent.py` | Cross-scanner normalized findings, code snippet checks, vulnerability metadata | `list[ValidatedFinding]` (`confirmed` / `potential` / `needs_human_review`) |
| Report Generation Agent | `app/agents/report_agent.py` | Validated findings, risk summary, scanner statuses, ontology summary | `AuditReport` (Markdown, JSON, HTML) |

---

## 6. MCP Server Design

Implemented with the official `mcp` Python SDK (`FastMCP` / stdio server in `backend/app/mcp/server.py`) and consumed by `backend/app/mcp/client.py` via real stdio client sessions.

Exposed tools (10):
1. `clone_repository(repo_url)`
2. `inspect_repository(workspace_path)`
3. `discover_dependencies(workspace_path)`
4. `run_semgrep(workspace_path)`
5. `run_gitleaks(workspace_path)`
6. `run_osv_scanner(workspace_path)`
7. `run_trivy(workspace_path)`
8. `generate_sbom(workspace_path)`
9. `retrieve_vulnerability_information(package_name, version)`
10. `generate_security_report(findings)`

Every tool enforces Pydantic input validation, workspace-root path containment (least privilege), timeouts, bounded retries for transient errors, structured JSON outputs, and redacted structured logging.

---

## 7. Knowledge Layer Design: Ontology vs. RAG vs. Prompt

Separating knowledge across three mechanisms prevents hallucination and keeps reasoning transparent:

| Layer | Technology | What Belongs Here | Why |
|-------|------------|-------------------|-----|
| **Ontology / Knowledge Graph** | RDFLib (OWL-compatible, Turtle) | Stable entities & structural facts: `Repository`, `Module`, `File`, `Package`, `Vulnerability`, `CVE`, `CWE`, `SecurityFinding`, `DependencyRelationship`, and relationships (`containsModule`, `containsFile`, `dependsOn`, `hasVulnerability`, `belongsTo`, `affectsFile`, `affectsPackage`) | Exact relational queries (e.g., which packages affect which repos/CVEs/CWEs), deterministic lineage, zero embedding ambiguity |
| **RAG Vector Index** | ChromaDB + Sentence Transformers | Semi-structured prose & documentation: OWASP Cheat Sheets, CWE mitigation guides, secure coding patterns, dependency remediation playbooks | Semantic retrieval over rich text explanations with source citations (`source`, `title`, `category`, `cwe_id`, `ecosystem`) |
| **Prompt Context** | Runtime Gemini prompts | Ephemeral task instructions, the specific finding's scanner evidence, matched code snippet, retrieved RAG excerpts, output JSON schema constraints | Task-specific, short-lived, grounded directly in tool output and cited docs |

---

## 8. Failure Classification & Observability

Every agent and MCP tool call emits a structured JSON trace event containing:
`audit_id`, `agent_name`, `tool_name`, `duration_ms`, `input_valid`, `output_status`, `error_message`, `failure_class`, `retry_count`, `model_name`, `token_usage`.

Failure taxonomy:
1. `agent_failure`
2. `tool_failure`
3. `repository_data_failure`
4. `llm_failure`
5. `rag_retrieval_failure`
6. `evaluation_failure`

A log redaction filter masks API keys, bearer tokens, MongoDB URIs, GitHub tokens, and detected secret values before writing logs.

---

## 9. Security Controls for Auditing Untrusted Repositories

- Strict GitHub URL allowlist (`https://github.com/<owner>/<repo>`) with DNS resolution checking to reject loopback, private, link-local, multicast, and reserved IP ranges (SSRF protection).
- Path normalization ensuring all accessed paths remain strictly inside `WORKSPACE_ROOT`.
- Git cloning uses `--depth 1`, `--no-tags`, `core.hooksPath` disabled, `GIT_TERMINAL_PROMPT=0`, and symlink escape checks.
- Subprocesses run with `shell=False` and an allowlisted minimal environment (no `GEMINI_API_KEY`, `MONGODB_URI`, or `GITHUB_TOKEN` passed to scanners).
- Request body size limit, repository size limit, per-scanner timeout, and guaranteed workspace cleanup in `finally` blocks.
