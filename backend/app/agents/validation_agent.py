"""Agent 4: Vulnerability Validation Agent.

Deduplicates cross-scanner findings, checks code-path relevance, assigns confidence
scores, enriches explanations from RAG + Gemini, and flags uncertain items for human
review. Never silently discards a scanner-backed finding.
"""

from __future__ import annotations

import time

from app.models.domain import (
    SEVERITY_ORDER,
    FailureClass,
    FindingCategory,
    NormalizedFinding,
    RetrievedChunk,
    TraceEvent,
    ValidatedFinding,
    ValidationStatus,
)
from app.services.llm import GeminiClient

# Test/fixture path hints reduce confidence slightly and trigger human review rather than dropping.
_TEST_PATH_HINTS = ("/test/", "/tests/", "_test.", ".test.", "example", "sample", "mock", "fixture")


def deduplicate_findings(findings: list[NormalizedFinding]) -> tuple[list[NormalizedFinding], dict[str, list[str]]]:
    """Merge duplicate findings sharing the same normalized fingerprint across scanners."""
    by_fp: dict[str, NormalizedFinding] = {}
    duplicates: dict[str, list[str]] = {}

    for finding in findings:
        fp = finding.fingerprint
        if fp not in by_fp:
            clone = finding.model_copy(deep=True)
            if clone.source.value not in clone.scanner_sources:
                clone.scanner_sources = [*clone.scanner_sources, clone.source.value]
            by_fp[fp] = clone
            duplicates[fp] = []
            continue

        existing = by_fp[fp]
        duplicates[fp].append(finding.finding_id)
        for src in finding.scanner_sources or [finding.source.value]:
            if src not in existing.scanner_sources:
                existing.scanner_sources.append(src)
        # Keep the higher severity and richest metadata.
        if SEVERITY_ORDER.get(finding.severity, 0) > SEVERITY_ORDER.get(existing.severity, 0):
            existing.severity = finding.severity
        existing.cwe_ids = sorted(set(existing.cwe_ids) | set(finding.cwe_ids))
        existing.cve_ids = sorted(set(existing.cve_ids) | set(finding.cve_ids))
        existing.ghsa_ids = sorted(set(existing.ghsa_ids) | set(finding.ghsa_ids))
        if existing.dependency and finding.dependency:
            if not existing.dependency.fixed_version and finding.dependency.fixed_version:
                existing.dependency.fixed_version = finding.dependency.fixed_version
            if existing.dependency.dependency_type == "unknown" and finding.dependency.dependency_type != "unknown":
                existing.dependency.dependency_type = finding.dependency.dependency_type
            existing.dependency.references = sorted(
                set(existing.dependency.references) | set(finding.dependency.references)
            )[:6]
        if not existing.remediation and finding.remediation:
            existing.remediation = finding.remediation

    return list(by_fp.values()), duplicates


def _is_test_like_path(file_path: str) -> bool:
    norm = f"/{file_path.lower().replace('\\', '/')}"
    return any(hint in norm for hint in _TEST_PATH_HINTS)


def _match_rag_chunks(finding: NormalizedFinding, chunks: list[RetrievedChunk]) -> list[RetrievedChunk]:
    if not chunks:
        return []
    cwe_set = {c.upper() for c in finding.cwe_ids}
    matched = [ch for ch in chunks if ch.cwe_id and ch.cwe_id.upper() in cwe_set]
    if matched:
        return matched[:3]
    if finding.category == FindingCategory.DEPENDENCY:
        dep_hits = [ch for ch in chunks if ch.category.lower() == "dependency"]
        if dep_hits:
            return dep_hits[:2]
    if finding.category == FindingCategory.SECRET:
        sec_hits = [ch for ch in chunks if ch.category.lower() == "secrets"]
        if sec_hits:
            return sec_hits[:2]
    return chunks[:2]


def run_validation_agent(
    *,
    audit_id: str,
    normalized_findings: list[NormalizedFinding],
    retrieved_knowledge: list[RetrievedChunk],
    llm_client: GeminiClient | None = None,
    max_llm_enrich: int = 12,
) -> tuple[list[ValidatedFinding], list[TraceEvent], list[str]]:
    """Validate normalized findings with deterministic checks + optional Gemini enrichment."""
    start = time.perf_counter()
    warnings: list[str] = []
    deduped, dup_map = deduplicate_findings(normalized_findings)

    # Sort highest severity first so LLM enrichment focuses on top risks.
    deduped.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path))

    validated: list[ValidatedFinding] = []
    for f in deduped:
        sources_count = len(set(f.scanner_sources or [f.source.value]))
        test_path = _is_test_like_path(f.file_path) if f.file_path else False
        refs = _match_rag_chunks(f, retrieved_knowledge)
        ref_sources = sorted({r.source for r in refs if r.source})
        if f.dependency:
            ref_sources.extend(u for u in f.dependency.references if u not in ref_sources)
        ref_sources = ref_sources[:5]

        # Deterministic confidence heuristic based on evidence strength.
        if f.is_ai_suggested:
            status = ValidationStatus.NEEDS_HUMAN_REVIEW
            confidence = 0.45
            notes = "AI-suggested finding without independent deterministic scanner confirmation."
            needs_review = True
        elif f.category == FindingCategory.DEPENDENCY and (f.cve_ids or f.ghsa_ids):
            status = ValidationStatus.CONFIRMED
            confidence = 0.95 if sources_count >= 2 else 0.88
            notes = (
                f"Corroborated by {sources_count} scanner(s) against vulnerability advisory metadata."
                if sources_count >= 2
                else "Matched vulnerability advisory ID from dependency scanner."
            )
            needs_review = False
        elif f.category == FindingCategory.SECRET and test_path:
            status = ValidationStatus.NEEDS_HUMAN_REVIEW
            confidence = 0.55
            notes = "Secret pattern found in test/example/fixture path; verify whether it is synthetic or real."
            needs_review = True
        elif f.category == FindingCategory.SECRET:
            status = ValidationStatus.CONFIRMED if sources_count >= 2 else ValidationStatus.POTENTIAL
            confidence = 0.90 if sources_count >= 2 else 0.78
            notes = "Secret detected by deterministic pattern/entropy scanner; rotate if real."
            needs_review = status != ValidationStatus.CONFIRMED
        elif f.category in (FindingCategory.SAST, FindingCategory.MISCONFIGURATION):
            if test_path:
                status = ValidationStatus.NEEDS_HUMAN_REVIEW
                confidence = 0.50
                notes = "Located in test/sample path; retained for review rather than silently discarded."
                needs_review = True
            else:
                status = ValidationStatus.CONFIRMED if sources_count >= 2 else ValidationStatus.POTENTIAL
                confidence = 0.85 if sources_count >= 2 else 0.72
                notes = f"Deterministic rule match ({f.rule_id})."
                needs_review = False
        else:
            status = ValidationStatus.NEEDS_HUMAN_REVIEW
            confidence = 0.50
            notes = "Flagged for human verification."
            needs_review = True

        # Ground default explanation/remediation deterministically in finding + RAG docs.
        explanation = f.description
        remediation = f.remediation
        if refs and not remediation:
            remediation = f"Follow guidance from {refs[0].title} ({refs[0].source})."

        validated.append(
            ValidatedFinding(
                finding=f,
                validation_status=status,
                confidence=round(confidence, 2),
                validation_notes=notes,
                ai_explanation=explanation,
                remediation_suggestion=remediation,
                references=ref_sources,
                duplicate_of=dup_map.get(f.fingerprint, []),
                code_path_relevant=not test_path,
                needs_human_review=needs_review,
            )
        )

    # Optional Gemini batch enrichment (never discards findings, never invents fixed versions).
    model_used: str | None = None
    token_usage: dict[str, int] = {}
    llm_error: str | None = None
    llm_failure_class: FailureClass | None = None

    if llm_client and llm_client.available and validated:
        batch = validated[:max_llm_enrich]
        compact_items = []
        for vf in batch:
            f = vf.finding
            rag_ctx = [
                {"title": r.title, "source": r.source, "excerpt": r.content[:280]}
                for r in _match_rag_chunks(f, retrieved_knowledge)
            ]
            compact_items.append(
                {
                    "finding_id": f.finding_id,
                    "title": f.title,
                    "category": f.category.value,
                    "severity": f.severity.value,
                    "file_path": f.file_path,
                    "cwe_ids": f.cwe_ids,
                    "cve_ids": f.cve_ids,
                    "fixed_version": f.dependency.fixed_version if f.dependency else "",
                    "description": f.description[:300],
                    "rag_references": rag_ctx,
                }
            )
        prompt = (
            "For each security finding below, return a JSON array of objects with keys: "
            "finding_id, ai_explanation (1-2 factual sentences), remediation_suggestion "
            "(concrete action; NEVER invent a fixed version that is not already provided), "
            "needs_human_review (boolean).\n\n"
            f"Findings JSON:\n{compact_items}"
        )
        data, resp = llm_client.generate_json(
            prompt,
            system_instruction=(
                "You are a security validation assistant. Base explanations strictly on the supplied "
                "scanner evidence and RAG excerpts. Never invent CVEs, versions, or discard findings."
            ),
            audit_id=audit_id,
            agent_name="validation_agent",
        )
        model_used = resp.model_name
        token_usage = resp.token_usage
        if isinstance(data, list):
            by_id = {vf.finding.finding_id: vf for vf in batch}
            for item in data:
                if not isinstance(item, dict):
                    continue
                fid = str(item.get("finding_id", ""))
                target = by_id.get(fid)
                if not target:
                    continue
                if item.get("ai_explanation"):
                    target.ai_explanation = str(item["ai_explanation"])[:800]
                if item.get("remediation_suggestion"):
                    target.remediation_suggestion = str(item["remediation_suggestion"])[:800]
                if item.get("needs_human_review") is True:
                    target.needs_human_review = True
        elif resp.error_message:
            llm_error = resp.error_message
            llm_failure_class = FailureClass.LLM_FAILURE
            warnings.append(f"LLM enrichment skipped (deterministic validation kept): {resp.error_message}")

    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    trace = TraceEvent(
        audit_id=audit_id,
        agent_name="validation_agent",
        tool_name="deduplicate_and_validate",
        duration_ms=duration_ms,
        output_status="ok" if not llm_error else "partial",
        error_message=llm_error,
        failure_class=llm_failure_class,
        model_name=model_used,
        token_usage=token_usage,
    )
    return validated, [trace], warnings
