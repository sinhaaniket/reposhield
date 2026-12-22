---
title: Insecure Deserialization and Code Evaluation
source: OWASP Deserialization Cheat Sheet & CWE-502 / CWE-95
category: deserialization
cwe_id: CWE-502
ecosystem: PyPI
---

# Unsafe Deserialization (CWE-502) and Code Evaluation (CWE-95)

Functions like `pickle.load()`, `pickle.loads()`, `yaml.load()` without `SafeLoader`, `eval()`, and `exec()` can execute arbitrary code when processing untrusted payloads.

## Primary Defenses
1. **Replace Pickle with Safe Formats:** Use JSON (`json.loads`), Protocol Buffers, or MessagePack with strict schema validation (e.g., Pydantic) for untrusted data.
2. **Use Safe YAML Loading:** Always call `yaml.safe_load()` or pass `Loader=yaml.SafeLoader`.
3. **Avoid `eval()` / `exec()`:** Use `ast.literal_eval()` for simple Python literals, or use structured dispatch tables and safe expression parsers.
4. **Verify Integrity:** When binary serialization is strictly unavoidable between trusted services, authenticate payloads with HMAC signatures and verify before deserializing.
