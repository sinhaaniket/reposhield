---
title: Server-Side Request Forgery (SSRF) Prevention
source: OWASP SSRF Prevention Cheat Sheet (CWE-918)
category: ssrf
cwe_id: CWE-918
ecosystem: general
---

# Server-Side Request Forgery Prevention (CWE-918)

SSRF occurs when a server fetches a URL controlled by an attacker without adequate validation, enabling access to internal networks (`127.0.0.1`, `10.0.0.0/8`, `192.168.0.0/16`), cloud metadata services (`169.254.169.254`), or local services.

## Primary Defenses
1. **Strict Allow-lists:** Allow only required schemes (`https`), hostnames (e.g., `github.com`), and URL path formats. Reject credentials, arbitrary ports, and unexpected queries/fragments.
2. **Resolve and Block Internal IPs:** Resolve DNS before connecting and reject loopback, private, link-local, multicast, unspecified, and reserved IP ranges.
3. **Network Egress Controls:** Isolate fetcher/scanner workloads so they cannot reach internal RFC1918 networks or metadata endpoints.
4. **Disable Unvalidated Redirects:** Re-validate redirect targets against the same allow-list if redirects are followed.
