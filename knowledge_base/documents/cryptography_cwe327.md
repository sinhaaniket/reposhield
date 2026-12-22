---
title: Cryptographic Failures and TLS Verification
source: OWASP Cryptographic Storage Cheat Sheet (CWE-327 / CWE-295)
category: cryptography
cwe_id: CWE-327
ecosystem: general
---

# Weak Cryptography (CWE-327) and Disabled TLS Verification (CWE-295)

Using deprecated hash algorithms (MD5, SHA-1) for security purposes leaves systems vulnerable to collision attacks and weak password storage. Disabling TLS verification (`verify=False`) exposes traffic to man-in-the-middle (MITM) attacks.

## Primary Defenses
1. **Strong Hashing:** Use SHA-256 or SHA-3 for integrity checks. For passwords, use Argon2id, bcrypt, or scrypt with unique per-user salts.
2. **Modern TLS:** Keep certificate verification enabled (`verify=True` by default in `requests`/`httpx`). For internal CAs, supply a custom CA bundle via `verify="/path/to/ca.pem"` rather than disabling verification.
3. **CSPRNG for Tokens:** Generate session IDs, API keys, and nonces with `secrets` in Python or `crypto.randomBytes` in Node.js — never `random`.
