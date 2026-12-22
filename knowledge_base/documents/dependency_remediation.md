---
title: Dependency Vulnerability Remediation Guide
source: OWASP Vulnerable and Outdated Components (A06:2021) & OSV/GHSA Guidance
category: dependency
cwe_id: CWE-1395
ecosystem: PyPI
---

# Vulnerable Dependency Remediation Guide (CWE-1395)

Applications inherit vulnerabilities from both direct dependencies (explicitly listed in `requirements.txt`, `pyproject.toml`, `package.json`) and transitive dependencies (pulled indirectly through lockfiles).

## Remediation Workflow
1. **Verify Affected Version & Advisory:** Confirm the installed version matches the vulnerable range reported by OSV-Scanner or Trivy using CVE or GHSA identifiers. Do not invent fixed versions — rely only on advisory metadata.
2. **Prioritize Direct & Critical Issues:** Upgrade direct packages with Critical/High CVEs and known fixed versions first.
3. **Handle Transitive Dependencies:** Update the parent direct package, or pin/override the transitive package version if compatible, then regenerate the lockfile.
4. **Maintain an SBOM:** Generate CycloneDX SBOMs (e.g., via Syft) for every audit so newly disclosed CVEs can be mapped rapidly to deployed components.
5. **Run Regression Tests After Upgrading:** Always execute unit/integration tests after bumping versions to catch breaking API changes.
6. **If No Fix Exists:** Evaluate whether the vulnerable code path is reachable, apply vendor mitigations, or plan migration to a maintained alternative.
