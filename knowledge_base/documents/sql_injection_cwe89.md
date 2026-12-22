---
title: SQL Injection Prevention Cheat Sheet
source: OWASP Cheat Sheet Series (https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
category: injection
cwe_id: CWE-89
ecosystem: general
---

# SQL Injection Prevention (CWE-89)

SQL injection occurs when untrusted input is concatenated, interpolated (such as Python f-strings or `%` formatting), or embedded directly into SQL commands. Attackers can bypass authentication, exfiltrate sensitive records, or modify/destroy database data.

## Primary Defenses
1. **Prepared Statements (Parameterized Queries):** Always pass user-supplied values as bound parameters (for example, `cursor.execute("SELECT * FROM users WHERE email = ?", (email,))` or SQLAlchemy bound parameters).
2. **Stored Procedures with Parameterization:** Ensure stored procedures themselves do not concatenate dynamic SQL strings.
3. **Allow-list Input Validation:** For identifiers that cannot be parameterized (such as table names, column names, or sort directions), validate against a strict server-side allow-list.
4. **Least Privilege:** Run database accounts with the minimum permissions required (never superuser/admin).

## Verification Checklist
- Search for `execute(f"...")`, string concatenation with `+`, or `.format()` inside SQL execution calls.
- Ensure ORM raw queries (e.g., `text()`, `raw()`) bind parameters safely.
