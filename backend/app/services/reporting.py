"""RepoShield Report Builder (Markdown, JSON, and HTML) shared by Agent 5 and MCP server."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from app.models.domain import (
    SEVERITY_ORDER,
    AuditReport,
    AuditStatus,
    NormalizedFinding,
    RiskSummary,
    Severity,
    ValidatedFinding,
)


def render_markdown_report(report: AuditReport, validated: list[ValidatedFinding]) -> str:
    lines: list[str] = [
        "# RepoShield Security Audit Report",
        "",
        f"- **Audit ID:** `{report.audit_id}`",
        f"- **Repository:** {report.repository_url}",
        f"- **Generated At:** {report.generated_at.isoformat()}",
        f"- **Status:** `{report.status.value}`",
        f"- **Risk Score:** **{report.risk_summary.score:.1f} / 100** ({report.risk_summary.rating.upper()})",
        "",
        "## Executive Summary",
        "",
        report.executive_summary,
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in ("critical", "high", "medium", "low", "info", "unknown"):
        lines.append(f"| {sev.capitalize()} | {report.risk_summary.severity_counts.get(sev, 0)} |")

    lines.extend(
        [
            "",
            f"- Total Findings: **{report.risk_summary.total_findings}**",
            f"- Confirmed: **{report.risk_summary.confirmed_findings}**",
            f"- Potential: **{report.risk_summary.potential_findings}**",
            f"- Needs Human Review: **{report.risk_summary.needs_human_review}**",
            f"- AI-Suggested (unverified separately): **{report.risk_summary.ai_suggested_findings}**",
            "",
            "## Scanner Execution Summary",
            "",
            "| Scanner | Status |",
            "|---------|--------|",
        ]
    )
    for scanner, status in sorted(report.scanner_summary.items()):
        lines.append(f"| `{scanner}` | `{status}` |")

    if report.top_risks:
        lines.extend(["", "## Top Security Risks", ""])
        for risk in report.top_risks:
            lines.append(f"- {risk}")

    lines.extend(["", "## Findings", ""])
    if not validated:
        lines.append("No security or dependency findings were reported by the executed scanners.")
    else:
        ordered = sorted(
            validated,
            key=lambda vf: (-SEVERITY_ORDER.get(vf.finding.severity, 0), vf.finding.file_path),
        )
        for idx, vf in enumerate(ordered, start=1):
            f = vf.finding
            tag = " *(AI-Suggested)*" if f.is_ai_suggested else ""
            loc = f"`{f.file_path}`" + (f":{f.start_line}" if f.start_line else "") if f.file_path else "N/A"
            lines.extend(
                [
                    f"### {idx}. [{f.severity.value.upper()}] {f.title}{tag}",
                    "",
                    f"- **Finding ID:** `{f.finding_id}`",
                    f"- **Category:** `{f.category.value}` | **Source(s):** `{', '.join(f.scanner_sources or [f.source.value])}`",
                    f"- **Validation:** `{vf.validation_status.value}` (confidence: `{vf.confidence:.2f}`)",
                    f"- **Location:** {loc}",
                ]
            )
            if f.cwe_ids:
                lines.append(f"- **CWE:** {', '.join(f.cwe_ids)}")
            if f.cve_ids or f.ghsa_ids:
                lines.append(f"- **Advisories:** {', '.join(f.cve_ids + f.ghsa_ids)}")
            if f.dependency:
                d = f.dependency
                lines.append(
                    f"- **Dependency:** `{d.package_name}=={d.installed_version}` ({d.ecosystem}, {d.dependency_type})"
                    + (f" | **Fixed:** `{d.fixed_version}`" if d.fixed_version else "")
                )
            lines.extend(["", f.description])
            if vf.ai_explanation:
                lines.extend(["", f"**Contextual Analysis:** {vf.ai_explanation}"])
            remed = vf.remediation_suggestion or f.remediation
            if remed:
                lines.extend(["", f"**Remediation:** {remed}"])
            if vf.references:
                lines.extend(["", "**References:** " + ", ".join(vf.references[:4])])
            lines.append("")

    if report.recommendations:
        lines.extend(["## Prioritized Recommendations", ""])
        for rec in report.recommendations:
            lines.append(f"1. {rec}")

    if report.ontology_summary:
        lines.extend(
            [
                "",
                "## Knowledge Graph Summary",
                "",
                f"- Triples: **{report.ontology_summary.get('triple_count', 0)}**",
                f"- Turtle export: `{report.ontology_summary.get('turtle_path', 'N/A')}`",
            ]
        )

    return "\n".join(lines).strip() + "\n"


def render_html_report(report: AuditReport, validated: list[ValidatedFinding]) -> str:
    esc = html.escape
    sev_rows = "".join(
        f"<tr><td>{esc(sev.capitalize())}</td><td>{report.risk_summary.severity_counts.get(sev, 0)}</td></tr>"
        for sev in ("critical", "high", "medium", "low", "info", "unknown")
    )
    scanner_rows = "".join(
        f"<tr><td><code>{esc(s)}</code></td><td><code>{esc(st)}</code></td></tr>"
        for s, st in sorted(report.scanner_summary.items())
    )
    badge_colors = {
        "critical": "#b91c1c",
        "high": "#dc2626",
        "medium": "#d97706",
        "low": "#2563eb",
        "info": "#4b5563",
        "unknown": "#6b7280",
    }
    ordered = sorted(
        validated,
        key=lambda vf: (-SEVERITY_ORDER.get(vf.finding.severity, 0), vf.finding.file_path),
    )
    cards = []
    for vf in ordered:
        f = vf.finding
        color = badge_colors.get(f.severity.value, "#6b7280")
        loc = f"{f.file_path}:{f.start_line}" if f.file_path and f.start_line else (f.file_path or "N/A")
        ai_tag = '<span class="tag">AI-Suggested</span>' if f.is_ai_suggested else ""
        remed = vf.remediation_suggestion or f.remediation
        expl_block = f"<p><strong>Contextual Analysis:</strong> {esc(vf.ai_explanation)}</p>" if vf.ai_explanation else ""
        remed_block = f"<p><strong>Remediation:</strong> {esc(remed)}</p>" if remed else ""
        cards.append(
            f"""
            <div class="card">
              <div class="card-head">
                <span class="badge" style="background:{color}">{esc(f.severity.value.upper())}</span>
                <strong>{esc(f.title)}</strong> {ai_tag}
              </div>
              <p class="meta">ID: <code>{esc(f.finding_id)}</code> | Source: <code>{esc(', '.join(f.scanner_sources or [f.source.value]))}</code> | Validation: <code>{esc(vf.validation_status.value)}</code> ({vf.confidence:.2f}) | Location: <code>{esc(loc)}</code></p>
              <p>{esc(f.description)}</p>
              {expl_block}
              {remed_block}
            </div>"""
        )
    findings_html = "\n".join(cards) if cards else "<p>No security or dependency findings reported.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>RepoShield Report - {esc(report.audit_id)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem auto; max-width: 980px; color: #1f2937; background: #f8fafc; padding: 0 1rem; }}
  h1, h2 {{ color: #0f172a; }}
  .hero {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 1.5rem; margin-bottom: 1.5rem; }}
  .score {{ font-size: 1.8rem; font-weight: 700; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff; margin: 0.75rem 0 1.5rem; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 0.5rem 0.75rem; text-align: left; }}
  th {{ background: #f1f5f9; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }}
  .card-head {{ display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 0.4rem; }}
  .badge {{ color: #fff; border-radius: 4px; padding: 0.15rem 0.5rem; font-size: 0.75rem; font-weight: 700; }}
  .tag {{ background: #ede9fe; color: #5b21b6; border-radius: 4px; padding: 0.1rem 0.45rem; font-size: 0.75rem; }}
  .meta {{ color: #475569; font-size: 0.85rem; }}
  code {{ background: #f1f5f9; padding: 0.1rem 0.3rem; border-radius: 3px; font-size: 0.88em; }}
</style>
</head>
<body>
  <div class="hero">
    <h1>RepoShield Security Audit Report</h1>
    <p><strong>Audit ID:</strong> <code>{esc(report.audit_id)}</code><br/>
       <strong>Repository:</strong> {esc(report.repository_url)}<br/>
       <strong>Status:</strong> <code>{esc(report.status.value)}</code> |
       <strong>Generated:</strong> {esc(report.generated_at.isoformat())}</p>
    <div class="score">Risk Score: {report.risk_summary.score:.1f} / 100 ({esc(report.risk_summary.rating.upper())})</div>
    <p>{esc(report.executive_summary)}</p>
  </div>
  <h2>Severity Breakdown</h2>
  <table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>{sev_rows}</tbody></table>
  <h2>Scanner Execution Summary</h2>
  <table><thead><tr><th>Scanner</th><th>Status</th></tr></thead><tbody>{scanner_rows}</tbody></table>
  <h2>Findings ({len(validated)})</h2>
  {findings_html}
</body>
</html>
"""


def build_simple_report_from_findings(findings_raw: list[dict[str, Any]], audit_id: str = "mcp-report", repository_url: str = "") -> dict[str, Any]:
    """Generate a compact structured report from raw finding dicts (used by MCP tool)."""
    counts: dict[str, int] = {s.value: 0 for s in Severity}
    for f in findings_raw:
        sev = str(f.get("severity", "unknown")).lower()
        counts[sev if sev in counts else "unknown"] += 1

    risk = RiskSummary(
        score=min(100.0, counts["critical"] * 25 + counts["high"] * 15 + counts["medium"] * 7 + counts["low"] * 2),
        rating="critical" if counts["critical"] else ("high" if counts["high"] else ("medium" if counts["medium"] else "low")),
        total_findings=len(findings_raw),
        severity_counts=counts,
    )
    report = AuditReport(
        audit_id=audit_id,
        repository_url=repository_url,
        status=AuditStatus.COMPLETED,
        executive_summary=f"Generated report covering {len(findings_raw)} finding(s).",
        risk_summary=risk,
    )
    validated = []
    for raw in findings_raw:
        try:
            nf = NormalizedFinding.model_validate(raw)
            validated.append(
                ValidatedFinding(
                    finding=nf,
                    validation_status="potential",
                    confidence=0.6,
                )
            )
        except Exception:  # noqa: BLE001
            continue
    md = render_markdown_report(report, validated)
    return {
        "audit_id": audit_id,
        "risk_summary": risk.model_dump(mode="json"),
        "markdown": md,
        "finding_count": len(findings_raw),
    }


def persist_report_files(report: AuditReport, output_dir: Path) -> dict[str, str]:
    """Save Markdown, JSON, and HTML report artifacts to ``output_dir``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / f"{report.audit_id}.md"
    json_path = output_dir / f"{report.audit_id}.json"
    html_path = output_dir / f"{report.audit_id}.html"

    md_path.write_text(report.markdown, encoding="utf-8")
    html_path.write_text(report.html, encoding="utf-8")
    json_payload = report.model_dump(mode="json", exclude={"markdown", "html"})
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    return {
        "markdown": str(md_path),
        "json": str(json_path),
        "html": str(html_path),
    }
