"""Agent 5: Report Generation Agent & Risk Calculator."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from app.models.domain import (
    SEVERITY_ORDER,
    SEVERITY_WEIGHTS,
    AuditReport,
    AuditStatus,
    FailureClass,
    RepositoryAnalysis,
    RiskSummary,
    SBOMSummary,
    ScannerExecutionResult,
    ScannerStatus,
    Severity,
    TraceEvent,
    ValidatedFinding,
    ValidationStatus,
)
from app.services.llm import GeminiClient
from app.services.reporting import (
    persist_report_files,
    render_html_report,
    render_markdown_report,
)


def calculate_risk_summary(validated_findings: list[ValidatedFinding]) -> RiskSummary:
    """Compute a deterministic risk score (0–100) and breakdown across findings."""
    sev_counts = {s.value: 0 for s in Severity}
    cat_counts: dict[str, int] = {}
    confirmed = potential = review = ai_suggested = 0
    weighted_sum = 0.0

    for vf in validated_findings:
        f = vf.finding
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1
        cat_counts[f.category.value] = cat_counts.get(f.category.value, 0) + 1
        if vf.validation_status == ValidationStatus.CONFIRMED:
            confirmed += 1
        elif vf.validation_status == ValidationStatus.POTENTIAL:
            potential += 1
        if vf.needs_human_review or vf.validation_status == ValidationStatus.NEEDS_HUMAN_REVIEW:
            review += 1
        if f.is_ai_suggested:
            ai_suggested += 1

        weight = SEVERITY_WEIGHTS.get(f.severity, 1.0)
        # Scale slightly by validation confidence while keeping critical findings heavy.
        weighted_sum += weight * (0.5 + 0.5 * vf.confidence)

    score = round(min(100.0, weighted_sum), 1)
    if score >= 75 or sev_counts["critical"] >= 2:
        rating = "critical"
    elif score >= 45 or sev_counts["critical"] >= 1 or sev_counts["high"] >= 3:
        rating = "high"
    elif score >= 20 or sev_counts["high"] >= 1 or sev_counts["medium"] >= 3:
        rating = "medium"
    elif score > 0:
        rating = "low"
    else:
        rating = "minimal"

    return RiskSummary(
        score=score,
        rating=rating,
        total_findings=len(validated_findings),
        confirmed_findings=confirmed,
        potential_findings=potential,
        needs_human_review=review,
        ai_suggested_findings=ai_suggested,
        severity_counts=sev_counts,
        category_counts=cat_counts,
    )


def determine_audit_status(
    errors: list[str],
    scanner_statuses: dict[str, ScannerExecutionResult],
) -> AuditStatus:
    if not scanner_statuses:
        return AuditStatus.FAILED if errors else AuditStatus.COMPLETED
    statuses = [s.status for s in scanner_statuses.values()]
    succeeded = sum(1 for st in statuses if st == ScannerStatus.SUCCESS)
    if succeeded == len(statuses) and not errors:
        return AuditStatus.COMPLETED
    if succeeded > 0:
        return AuditStatus.PARTIAL
    return AuditStatus.FAILED


def run_report_generation_agent(
    *,
    audit_id: str,
    repository_url: str,
    status: AuditStatus,
    repository_analysis: RepositoryAnalysis | None,
    sbom_summary: SBOMSummary | None,
    validated_findings: list[ValidatedFinding],
    risk_summary: RiskSummary,
    scanner_statuses: dict[str, ScannerExecutionResult],
    ontology_summary: dict[str, Any],
    errors: list[str],
    warnings: list[str],
    reports_dir: Path | None = None,
    llm_client: GeminiClient | None = None,
) -> tuple[AuditReport, list[TraceEvent], list[str]]:
    """Build Markdown, JSON, and HTML audit reports with optional Gemini executive summary."""
    start = time.perf_counter()
    agent_warnings: list[str] = []

    ordered = sorted(
        validated_findings,
        key=lambda vf: (-SEVERITY_ORDER.get(vf.finding.severity, 0), vf.finding.file_path),
    )
    top_risks = [
        f"[{vf.finding.severity.value.upper()}] {vf.finding.title}"
        + (f" ({vf.finding.file_path})" if vf.finding.file_path else "")
        for vf in ordered[:5]
    ]

    recommendations: list[str] = []
    seen_rec: set[str] = set()
    for vf in ordered:
        rec = (vf.remediation_suggestion or vf.finding.remediation).strip()
        if rec and rec not in seen_rec:
            seen_rec.add(rec)
            recommendations.append(rec)
        if len(recommendations) >= 8:
            break
    if not recommendations:
        recommendations.append("Keep dependencies up to date and maintain automated security scanning in CI.")

    scanner_summary = {name: sr.status.value for name, sr in scanner_statuses.items()}
    exec_summary = (
        f"Audit of {repository_url} finished with status '{status.value}'. "
        f"Identified {risk_summary.total_findings} deduplicated finding(s) "
        f"(risk score {risk_summary.score:.1f}/100, rating: {risk_summary.rating.upper()}): "
        f"{risk_summary.severity_counts.get('critical', 0)} critical, "
        f"{risk_summary.severity_counts.get('high', 0)} high, "
        f"{risk_summary.severity_counts.get('medium', 0)} medium, "
        f"{risk_summary.severity_counts.get('low', 0)} low."
    )
    if warnings:
        exec_summary += f" Partial/advisory notices recorded: {len(warnings)}."
    if errors:
        exec_summary += f" Errors encountered: {'; '.join(errors[:2])}."

    model_used: str | None = None
    token_usage: dict[str, int] = {}
    if llm_client and llm_client.available and status != AuditStatus.FAILED:
        prompt = (
            "Write a concise executive summary (3-4 sentences) for this security audit report. "
            "Use ONLY the exact metrics below; do not invent CVEs, versions, or findings.\n\n"
            f"Repository: {repository_url}\n"
            f"Status: {status.value}\n"
            f"Risk score: {risk_summary.score}/100 ({risk_summary.rating})\n"
            f"Severity counts: {risk_summary.severity_counts}\n"
            f"Scanner statuses: {scanner_summary}\n"
            f"Top risks: {top_risks}"
        )
        resp = llm_client.generate_text(
            prompt,
            system_instruction="You are writing a concise, factual executive summary for a security audit.",
            audit_id=audit_id,
            agent_name="report_generation_agent",
        )
        model_used = resp.model_name
        token_usage = resp.token_usage
        if resp.success and resp.text:
            exec_summary = resp.text
        elif resp.error_message:
            agent_warnings.append(f"LLM executive summary unavailable: {resp.error_message}")

    report_data = {
        "repository": repository_analysis.model_dump(mode="json") if repository_analysis else None,
        "sbom": {
            "generated": sbom_summary.generated if sbom_summary else False,
            "total_packages": sbom_summary.total_packages if sbom_summary else 0,
            "ecosystems": sbom_summary.ecosystems if sbom_summary else {},
            "sbom_path": sbom_summary.sbom_path if sbom_summary else None,
        },
        "validated_findings": [vf.model_dump(mode="json") for vf in ordered],
        "errors": errors,
        "warnings": [*warnings, *agent_warnings],
    }

    report = AuditReport(
        audit_id=audit_id,
        repository_url=repository_url,
        status=status,
        executive_summary=exec_summary,
        risk_summary=risk_summary,
        scanner_summary=scanner_summary,
        ontology_summary=ontology_summary,
        top_risks=top_risks,
        recommendations=recommendations,
        report_data=report_data,
    )
    report.markdown = render_markdown_report(report, ordered)
    report.html = render_html_report(report, ordered)

    if reports_dir is not None:
        report.saved_paths = persist_report_files(report, reports_dir / "audits")

    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    trace = TraceEvent(
        audit_id=audit_id,
        agent_name="report_generation_agent",
        tool_name="generate_report",
        duration_ms=duration_ms,
        output_status="ok",
        model_name=model_used,
        token_usage=token_usage,
        failure_class=FailureClass.AGENT_FAILURE if False else None,
    )
    return report, [trace], agent_warnings
