# RepoShield Development Plan & Milestones

Target environment: Windows laptop (no Docker Desktop), Python 3.12 venv, native Windows scanners (`gitleaks`, `osv-scanner`, `trivy`, `syft`), WSL/Linux-ready `semgrep` adapter, MongoDB Atlas, Google Gemini API (`google-genai`).

Each milestone leaves the repository in a working, tested state.

| Milestone | Scope | Verification |
|-----------|-------|--------------|
| **M1: Environment & Architecture** | Inspect host tools/resources, write `ARCHITECTURE.md`, `DEVELOPMENT_PLAN.md`, `.gitignore`, `.env.example`, `requirements.txt`, `pyproject.toml`. | Docs reviewed, dependency plan locked. |
| **M2: Runtime & Scanner Setup** | Install Python 3.12.10 side-by-side, create `.venv`, install Python dependencies, install native scanners (`gitleaks`, `osv-scanner`, `trivy`, `syft`) via `winget`. | `python --version`, scanner `--version` checks, imports succeed. |
| **M3: Core Foundation** | Config settings (`pydantic-settings`), secret-redacting structured logging + failure classes, Pydantic domain models, security validators (SSRF, path traversal), MongoDB Atlas repository layer (with testable interface), Gemini client wrapper. | Unit tests for config, validators, models, logging redaction, DB repo. |
| **M4: Scanners & MCP Server/Client** | Pluggable runner (`local` + `docker` interface), normalizers and adapters for Semgrep, Gitleaks, OSV-Scanner, Trivy, Syft; repository inspector & dependency discovery; official MCP Python SDK server (10 tools) + real stdio MCP client. | Unit + real scanner integration tests + MCP client-server round-trip tests. |
| **M5: RAG Pipeline & RDF Ontology** | Curated local OWASP/CWE/remediation knowledge base, configurable chunking + metadata, ChromaDB + Sentence Transformers (2 embedding configs compared), RDFLib OWL-compatible ontology serialized to Turtle. | Unit + integration tests for ingestion, retrieval citations, ontology Turtle validation. |
| **M6: LangGraph Workflow & FastAPI** | 5 agents (`repository`, `security`, `dependency`, `validation`, `report`), risk scorer, Markdown/JSON/HTML report generators, `StateGraph` with parallel fan-out/fan-in and conditional edges, FastAPI endpoints + health checks. | Graph tests, end-to-end API tests against fixture repos, live smoke check. |
| **M7: Golden Dataset, Evaluation & CI** | 30+ curated golden fixtures (vulnerable code, safe baselines, vulnerable deps, fake secrets, FP traps), evaluation harness (Precision, Recall, F1, FPR, vuln/dep accuracy, tool success rate, RAG Recall@K/MRR, separate LLM explanation eval), regression comparator, GitHub Actions (`ci.yml`, `evaluation.yml`), Dockerfiles. | `pytest` full suite + evaluation run JSON + regression comparison pass. |
| **M8: Final Verification & Docs** | Sample security reports generated from real scanner runs, complete `README.md` with setup, architecture, MCP contracts, RAG/ontology rationale, evaluation methodology, and known limitations. | Clean pytest + eval run verified end to end. |
