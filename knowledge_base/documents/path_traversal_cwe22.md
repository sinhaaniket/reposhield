---
title: Path Traversal Defense Guidelines
source: CWE-22 & OWASP Path Traversal Guide
category: filesystem
cwe_id: CWE-22
ecosystem: general
---

# Path Traversal Prevention (CWE-22)

Path traversal occurs when user-supplied paths containing `..`, absolute paths, or symlinks escape an intended base directory, allowing unauthorized file reads, writes, or deletions.

## Primary Defenses
1. **Canonicalize and Verify Containment:** Resolve both the base directory and target path (`Path.resolve()`) and confirm `target.is_relative_to(base_root)`.
2. **Handle Symlinks Carefully:** Walk directories with `followlinks=False` and reject symlink escapes outside the workspace root.
3. **Restrict File Operations:** Never pass unsanitized filenames to `open()`, `shutil.rmtree()`, or archive extractors. Enforce maximum file counts and sizes.
