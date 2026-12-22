---
title: Secrets Management Cheat Sheet
source: OWASP Cheat Sheet Series (https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
category: secrets
cwe_id: CWE-798
ecosystem: general
---

# Hardcoded Secrets and Credentials (CWE-798)

Hardcoding API keys, database connection strings, private keys, or cloud access tokens in source code exposes credentials to anyone with repository access, CI logs, or git history. Removing a secret in a later commit does not revoke it from history.

## Remediation Playbook
1. **Rotate and Revoke Immediately:** Treat any committed credential as compromised. Rotate it in the provider console (AWS IAM, GitHub, Google AI Studio, MongoDB Atlas, etc.).
2. **Externalize Configuration:** Load secrets via environment variables or a dedicated secret manager (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault, GCP Secret Manager).
3. **Prevent Future Leaks:** Add `.env` to `.gitignore`, commit only placeholder templates in `.env.example`, and run Gitleaks in pre-commit hooks and CI.
4. **Purge Git History if Needed:** After rotation, remove leaked blobs from history using `git filter-repo` if repository policy requires it.
5. **Redact Logs:** Never print secrets, authorization headers, or full connection URIs in application logs or exception messages.
