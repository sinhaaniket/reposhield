---
title: Cross-Site Scripting (XSS) Prevention Cheat Sheet
source: OWASP Cheat Sheet Series (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
category: xss
cwe_id: CWE-79
ecosystem: npm
---

# Cross-Site Scripting Prevention (CWE-79)

XSS happens when untrusted data is rendered in HTML, attributes, or JavaScript without context-aware encoding, allowing attackers to execute scripts in victims' browsers.

## Primary Defenses
1. **Context-Aware Output Encoding:** Escape untrusted data with `html.escape()` in server-side HTML templates (as RepoShield's HTML report generator does) or use auto-escaping frameworks like Jinja2 (`autoescape=True`) and React JSX.
2. **Avoid Dangerous Sinks:** Avoid `innerHTML`, `dangerouslySetInnerHTML`, `document.write()`, and `|safe` template filters on user data.
3. **Content Security Policy (CSP):** Deploy strict CSP headers to reduce the blast radius of injection bugs.
