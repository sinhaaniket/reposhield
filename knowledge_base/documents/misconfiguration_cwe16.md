---
title: Container and Configuration Security Misconfigurations
source: OWASP Security Misconfiguration (A05:2021) & CIS Docker Benchmark
category: misconfiguration
cwe_id: CWE-16
ecosystem: general
---

# Security Misconfigurations (CWE-16)

Misconfigurations in Dockerfiles, CI/CD workflows, cloud infrastructure (Terraform), and application configs frequently expose workloads to privilege escalation or lateral movement.

## Hardening Checklist
1. **Non-Root Containers:** Always specify a non-root `USER` in Dockerfiles and avoid `--privileged`.
2. **Pin Base Images & Versions:** Avoid floating `:latest` tags in production builds where reproducibility matters.
3. **Drop Linux Capabilities:** Run scanner/worker containers with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--network=none`, and read-only mounts.
4. **Least-Privilege CI/CD:** Set explicit minimal `permissions:` in GitHub Actions workflows and store API keys in encrypted repository secrets.
