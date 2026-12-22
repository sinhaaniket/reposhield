# RepoShield Security Audit Report

- **Audit ID:** `sample_demo_audit`
- **Repository:** https://github.com/example/demo-vuln-app
- **Generated At:** 2026-12-22T14:42:02.517475+00:00
- **Status:** `partial`
- **Risk Score:** **100.0 / 100** (CRITICAL)

## Executive Summary

Audit of https://github.com/example/demo-vuln-app finished with status 'partial'. Identified 22 deduplicated finding(s) (risk score 100.0/100, rating: CRITICAL): 1 critical, 9 high, 12 medium, 0 low. Partial/advisory notices recorded: 1.

## Severity Breakdown

| Severity | Count |
|----------|-------|
| Critical | 1 |
| High | 9 |
| Medium | 12 |
| Low | 0 |
| Info | 0 |
| Unknown | 0 |

- Total Findings: **22**
- Confirmed: **20**
- Potential: **2**
- Needs Human Review: **2**
- AI-Suggested (unverified separately): **0**

## Scanner Execution Summary

| Scanner | Status |
|---------|--------|
| `gitleaks` | `success` |
| `osv-scanner` | `success` |
| `semgrep` | `unavailable` |
| `syft` | `success` |
| `trivy` | `success` |

## Top Security Risks

- [CRITICAL] pyyaml 5.3.1 (CVE-2020-14343) (requirements.txt)
- [HIGH] Hardcoded secret (private-key) (demo_key.pem)
- [HIGH] Hardcoded secret (private-key) (demo_key.pem)
- [HIGH] requests 2.19.1 (CVE-2018-18074) (requirements.txt)
- [HIGH] urllib3 1.23.0 (CVE-2019-11324) (requirements.txt)

## Findings

### 1. [CRITICAL] pyyaml 5.3.1 (CVE-2020-14343)

- **Finding ID:** `osv-375603724cf8`
- **Category:** `dependency` | **Source(s):** `osv-scanner, trivy`
- **Validation:** `confirmed` (confidence: `0.95`)
- **Location:** `requirements.txt`
- **CWE:** CWE-20
- **Advisories:** CVE-2020-14343, GHSA-8q59-q68h-6hv4
- **Dependency:** `pyyaml==5.3.1` (PyPI, direct) | **Fixed:** `5.4`

A vulnerability was discovered in the PyYAML library in versions before 5.4, where it is susceptible to arbitrary code execution when it processes untrusted YAML files through the full_load method or with the FullLoader loader. Applications that use the library to process untrusted input may be vulnerable to this flaw. This flaw allows an attacker to execute arbitrary code on the system by abusing the python/object/new constructor. This flaw is due to an incomplete fix for CVE-2020-1747.

**Contextual Analysis:** A vulnerability was discovered in the PyYAML library in versions before 5.4, where it is susceptible to arbitrary code execution when it processes untrusted YAML files through the full_load method or with the FullLoader loader. Applications that use the library to process untrusted input may be vulnerable to this flaw. This flaw allows an attacker to execute arbitrary code on the system by abusing the python/object/new constructor. This flaw is due to an incomplete fix for CVE-2020-1747.

**Remediation:** Upgrade pyyaml from 5.3.1 to 5.4 or later.

**References:** https://access.redhat.com/security/cve/CVE-2020-14343, https://bugzilla.redhat.com/show_bug.cgi?id=1860466, https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2020-14343, https://errata.almalinux.org/8/ALSA-2021-2583.html

### 2. [HIGH] Hardcoded secret (private-key)

- **Finding ID:** `gitleaks-08b7390fabd9`
- **Category:** `secret` | **Source(s):** `gitleaks`
- **Validation:** `potential` (confidence: `0.78`)
- **Location:** `demo_key.pem`:1
- **CWE:** CWE-798

Identified a Private Key, which may compromise cryptographic security and sensitive data encryption. Redacted preview: REDACTED

**Contextual Analysis:** Identified a Private Key, which may compromise cryptographic security and sensitive data encryption. Redacted preview: REDACTED

**Remediation:** Remove the secret from source control, rotate/revoke it immediately, and load credentials from environment variables or a secret manager.

### 3. [HIGH] Hardcoded secret (private-key)

- **Finding ID:** `trivy-9a32d0d51e7b`
- **Category:** `secret` | **Source(s):** `trivy`
- **Validation:** `potential` (confidence: `0.78`)
- **Location:** `demo_key.pem`:2
- **CWE:** CWE-798

Trivy detected a secret matching rule 'private-key'. Value redacted.

**Contextual Analysis:** Trivy detected a secret matching rule 'private-key'. Value redacted.

**Remediation:** Remove secret from repository, rotate immediately, and use environment variables or a secret manager.

### 4. [HIGH] requests 2.19.1 (CVE-2018-18074)

- **Finding ID:** `osv-4e63ca344a24`
- **Category:** `dependency` | **Source(s):** `osv-scanner, trivy`
- **Validation:** `confirmed` (confidence: `0.95`)
- **Location:** `requirements.txt`
- **CWE:** CWE-522
- **Advisories:** CVE-2018-18074, GHSA-x84v-xcm2-53pg
- **Dependency:** `requests==2.19.1` (PyPI, direct) | **Fixed:** `c45d7c49ea75133e52ab22a8e9e13173938e36ff`

The Requests package before 2.20.0 for Python sends an HTTP Authorization header to an http URI upon receiving a same-hostname https-to-http redirect, which makes it easier for remote attackers to discover credentials by sniffing the network.

**Contextual Analysis:** The Requests package before 2.20.0 for Python sends an HTTP Authorization header to an http URI upon receiving a same-hostname https-to-http redirect, which makes it easier for remote attackers to discover credentials by sniffing the network.

**Remediation:** Upgrade requests from 2.19.1 to c45d7c49ea75133e52ab22a8e9e13173938e36ff or later.

**References:** http://docs.python-requests.org/en/master/community/updates/#release-and-version-history, http://lists.opensuse.org/opensuse-security-announce/2019-07/msg00024.html, https://access.redhat.com/errata/RHSA-2019:2035, https://access.redhat.com/errata/RHSA-2020:1605

### 5. [HIGH] urllib3 1.23.0 (CVE-2019-11324)

- **Finding ID:** `osv-d8a877da8451`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-295
- **Advisories:** CVE-2019-11324, GHSA-mh33-7rrq-662w
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `1.24.2`

The urllib3 library before 1.24.2 for Python mishandles certain cases where the desired set of CA certificates is different from the OS store of CA certificates, which results in SSL connections succeeding in situations where a verification failure is the correct outcome. This is related to use of the ssl_context, ca_certs, or ca_certs_dir argument.

**Contextual Analysis:** The urllib3 library before 1.24.2 for Python mishandles certain cases where the desired set of CA certificates is different from the OS store of CA certificates, which results in SSL connections succeeding in situations where a verification failure is the correct outcome. This is related to use of the ssl_context, ca_certs, or ca_certs_dir argument.

**Remediation:** Upgrade urllib3 from 1.23.0 to 1.24.2 or later.

**References:** http://lists.opensuse.org/opensuse-security-announce/2019-09/msg00039.html, http://lists.opensuse.org/opensuse-security-announce/2019-09/msg00041.html, http://www.openwall.com/lists/oss-security/2019/04/19/1, https://access.redhat.com/errata/RHSA-2019:3335

### 6. [HIGH] urllib3 1.23.0 (CVE-2023-43804)

- **Finding ID:** `osv-b8c2092f2ac7`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-200
- **Advisories:** CVE-2023-43804, GHSA-v845-jxx5-vc9f
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `644124ecd0b6e417c527191f866daa05a5a2056d`

urllib3 is a user-friendly HTTP client library for Python. urllib3 doesn't treat the `Cookie` HTTP header special or provide any helpers for managing cookies over HTTP, that is the responsibility of the user. However, it is possible for a user to specify a `Cookie` header and unknowingly leak information via HTTP redirects to a different origin if that user doesn't disable redirects explicitly. This issue has been patched in urllib3 version 1.26.17 or 2.0.5.

**Contextual Analysis:** urllib3 is a user-friendly HTTP client library for Python. urllib3 doesn't treat the `Cookie` HTTP header special or provide any helpers for managing cookies over HTTP, that is the responsibility of the user. However, it is possible for a user to specify a `Cookie` header and unknowingly leak information via HTTP redirects to a different origin if that user doesn't disable redirects explicitly. This issue has been patched in urllib3 version 1.26.17 or 2.0.5.

**Remediation:** Upgrade urllib3 from 1.23.0 to 644124ecd0b6e417c527191f866daa05a5a2056d or later.

**References:** https://github.com/pypa/advisory-database/tree/main/vulns/urllib3/PYSEC-2023-192.yaml, https://github.com/urllib3/urllib3/commit/01220354d389cd05474713f8c982d05c9b17aafb, https://github.com/urllib3/urllib3/commit/644124ecd0b6e417c527191f866daa05a5a2056d, https://github.com/urllib3/urllib3/security/advisories/GHSA-v845-jxx5-vc9f

### 7. [HIGH] urllib3 1.23.0 (CVE-2026-44431)

- **Finding ID:** `osv-14f94a5cf2be`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-200
- **Advisories:** CVE-2026-44431, GHSA-qccp-gfcp-xxvc
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `2.7.0`

urllib3 is an HTTP client library for Python. From 1.23 to before 2.7.0, cross-origin redirects followed from the low-level API via ProxyManager.connection_from_url().urlopen(..., assert_same_host=False) still forward these sensitive headers. This vulnerability is fixed in 2.7.0.

**Contextual Analysis:** urllib3 is an HTTP client library for Python. From 1.23 to before 2.7.0, cross-origin redirects followed from the low-level API via ProxyManager.connection_from_url().urlopen(..., assert_same_host=False) still forward these sensitive headers. This vulnerability is fixed in 2.7.0.

**Remediation:** Upgrade urllib3 from 1.23.0 to 2.7.0 or later.

**References:** https://github.com/urllib3/urllib3, https://github.com/urllib3/urllib3/security/advisories/GHSA-qccp-gfcp-xxvc, https://nvd.nist.gov/vuln/detail/CVE-2026-44431

### 8. [HIGH] urllib3 1.23.0 (CVE-2025-66471)

- **Finding ID:** `osv-19d15be0178b`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-409
- **Advisories:** CVE-2025-66471, GHSA-2xpw-w6gg-jr37
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `2.6.0`

urllib3 streaming API improperly handles highly compressed data

**Contextual Analysis:** urllib3 streaming API improperly handles highly compressed data

**Remediation:** Upgrade urllib3 from 1.23.0 to 2.6.0 or later.

**References:** https://github.com/advisories/GHSA-2xpw-w6gg-jr37, https://github.com/urllib3/urllib3, https://github.com/urllib3/urllib3/commit/c19571de34c47de3a766541b041637ba5f716ed7, https://github.com/urllib3/urllib3/commit/d0fde3672e4a4093f7587858dccfc298eb66e46c

### 9. [HIGH] urllib3 1.23.0 (CVE-2026-21441)

- **Finding ID:** `osv-afce78869716`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-409
- **Advisories:** CVE-2026-21441, GHSA-38jv-5279-wg99
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `2.6.3`

Decompression-bomb safeguards bypassed when following HTTP redirects (streaming API)

**Contextual Analysis:** Decompression-bomb safeguards bypassed when following HTTP redirects (streaming API)

**Remediation:** Upgrade urllib3 from 1.23.0 to 2.6.3 or later.

**References:** https://github.com/urllib3/urllib3, https://github.com/urllib3/urllib3/commit/8864ac407bba8607950025e0979c4c69bc7abc7b, https://github.com/urllib3/urllib3/security/advisories/GHSA-38jv-5279-wg99, https://lists.debian.org/debian-lts-announce/2026/01/msg00017.html

### 10. [HIGH] urllib3 1.23.0 (CVE-2026-97689)

- **Finding ID:** `osv-11abd5499f83`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-770
- **Advisories:** CVE-2026-97689, GHSA-vxq7-64xx-v4gw
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `2.8.0`

urllib3: HTTPResponse.stream()/read_chunked() buffers an unbounded chunk-size line into memory

**Contextual Analysis:** urllib3: HTTPResponse.stream()/read_chunked() buffers an unbounded chunk-size line into memory

**Remediation:** Upgrade urllib3 from 1.23.0 to 2.8.0 or later.

**References:** https://github.com/urllib3/urllib3, https://github.com/urllib3/urllib3/commit/cd770b059b543be29298ea5c52afb0b1b090f5ed, https://github.com/urllib3/urllib3/releases/tag/2.8.0, https://github.com/urllib3/urllib3/security/advisories/GHSA-vxq7-64xx-v4gw

### 11. [MEDIUM] requests 2.19.1 (CVE-2023-32681)

- **Finding ID:** `osv-565f6ff83dca`
- **Category:** `dependency` | **Source(s):** `osv-scanner, trivy`
- **Validation:** `confirmed` (confidence: `0.95`)
- **Location:** `requirements.txt`
- **CWE:** CWE-200
- **Advisories:** CVE-2023-32681, GHSA-j8r2-6x86-q33q
- **Dependency:** `requests==2.19.1` (PyPI, direct) | **Fixed:** `74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5`

Requests is a HTTP library. Since Requests 2.3.0, Requests has been leaking Proxy-Authorization headers to destination servers when redirected to an HTTPS endpoint. This is a product of how we use `rebuild_proxies` to reattach the `Proxy-Authorization` header to requests. For HTTP connections sent through the tunnel, the proxy will identify the header in the request itself and remove it prior to forwarding to the destination server. However when sent over HTTPS, the `Proxy-Authorization` header must be sent in the CONNECT request as the proxy has no visibility into the tunneled request. This results in Requests forwarding proxy credentials to the destination server unintentionally, allowing a malicious actor to potentially exfiltrate sensitive information. This issue has been patched in ve

**Contextual Analysis:** Requests is a HTTP library. Since Requests 2.3.0, Requests has been leaking Proxy-Authorization headers to destination servers when redirected to an HTTPS endpoint. This is a product of how we use `rebuild_proxies` to reattach the `Proxy-Authorization` header to requests. For HTTP connections sent through the tunnel, the proxy will identify the header in the request itself and remove it prior to forwarding to the destination server. However when sent over HTTPS, the `Proxy-Authorization` header must be sent in the CONNECT request as the proxy has no visibility into the tunneled request. This results in Requests forwarding proxy credentials to the destination server unintentionally, allowing a malicious actor to potentially exfiltrate sensitive information. This issue has been patched in ve

**Remediation:** Upgrade requests from 2.19.1 to 74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5 or later.

**References:** https://access.redhat.com/errata/RHSA-2023:4350, https://access.redhat.com/security/cve/CVE-2023-32681, https://bugzilla.redhat.com/2209469, https://bugzilla.redhat.com/show_bug.cgi?id=2209469

### 12. [MEDIUM] requests 2.19.1 (CVE-2024-47081)

- **Finding ID:** `osv-9590961cb4b3`
- **Category:** `dependency` | **Source(s):** `osv-scanner, trivy`
- **Validation:** `confirmed` (confidence: `0.95`)
- **Location:** `requirements.txt`
- **CWE:** CWE-522
- **Advisories:** CVE-2024-47081, GHSA-9hjg-9r4m-mvj7
- **Dependency:** `requests==2.19.1` (PyPI, direct) | **Fixed:** `2.32.4`

Requests vulnerable to .netrc credentials leak via malicious URLs

**Contextual Analysis:** Requests vulnerable to .netrc credentials leak via malicious URLs

**Remediation:** Upgrade requests from 2.19.1 to 2.32.4 or later.

**References:** http://seclists.org/fulldisclosure/2025/Jun/2, http://www.openwall.com/lists/oss-security/2025/06/03/11, http://www.openwall.com/lists/oss-security/2025/06/03/9, http://www.openwall.com/lists/oss-security/2025/06/04/1

### 13. [MEDIUM] requests 2.19.1 (CVE-2024-35195)

- **Finding ID:** `osv-59b0ee0b8d2e`
- **Category:** `dependency` | **Source(s):** `osv-scanner, trivy`
- **Validation:** `confirmed` (confidence: `0.95`)
- **Location:** `requirements.txt`
- **CWE:** CWE-670
- **Advisories:** CVE-2024-35195, GHSA-9wx4-h78v-vm56
- **Dependency:** `requests==2.19.1` (PyPI, direct) | **Fixed:** `2.32.0`

Requests `Session` object does not verify requests after making first request with verify=False

**Contextual Analysis:** Requests `Session` object does not verify requests after making first request with verify=False

**Remediation:** Upgrade requests from 2.19.1 to 2.32.0 or later.

**References:** https://access.redhat.com/errata/RHSA-2025:7049, https://access.redhat.com/security/cve/CVE-2024-35195, https://bugzilla.redhat.com/2282114, https://bugzilla.redhat.com/show_bug.cgi?id=2282114

### 14. [MEDIUM] requests 2.19.1 (CVE-2026-25645)

- **Finding ID:** `osv-604abcc8b6c3`
- **Category:** `dependency` | **Source(s):** `osv-scanner, trivy`
- **Validation:** `confirmed` (confidence: `0.95`)
- **Location:** `requirements.txt`
- **CWE:** CWE-377
- **Advisories:** CVE-2026-25645, GHSA-gc5v-m9x4-r6x2
- **Dependency:** `requests==2.19.1` (PyPI, direct) | **Fixed:** `2.33.0`

Requests is a HTTP library. Prior to version 2.33.0, the `requests.utils.extract_zipped_paths()` utility function uses a predictable filename when extracting files from zip archives into the system temporary directory. If the target file already exists, it is reused without validation. A local attacker with write access to the temp directory could pre-create a malicious file that would be loaded in place of the legitimate one. Standard usage of the Requests library is not affected by this vulnerability. Only applications that call `extract_zipped_paths()` directly are impacted. Starting in version 2.33.0, the library extracts files to a non-deterministic location. If developers are unable to upgrade, they can set `TMPDIR` in their environment to a directory with restricted write access.

**Contextual Analysis:** Requests is a HTTP library. Prior to version 2.33.0, the `requests.utils.extract_zipped_paths()` utility function uses a predictable filename when extracting files from zip archives into the system temporary directory. If the target file already exists, it is reused without validation. A local attacker with write access to the temp directory could pre-create a malicious file that would be loaded in place of the legitimate one. Standard usage of the Requests library is not affected by this vulnerability. Only applications that call `extract_zipped_paths()` directly are impacted. Starting in version 2.33.0, the library extracts files to a non-deterministic location. If developers are unable to upgrade, they can set `TMPDIR` in their environment to a directory with restricted write access.

**Remediation:** Upgrade requests from 2.19.1 to 2.33.0 or later.

**References:** https://access.redhat.com/security/cve/CVE-2026-25645, https://github.com/psf/requests, https://github.com/psf/requests/commit/66d21cb07bd6255b1280291c4fafb71803cdb3b7, https://github.com/psf/requests/releases/tag/v2.33.0

### 15. [MEDIUM] idna 2.7.0 (CVE-2024-3651)

- **Finding ID:** `osv-2a4f31b4de61`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-1333, CWE-400
- **Advisories:** CVE-2024-3651, GHSA-jjg7-2v4v-x38h
- **Dependency:** `idna==2.7.0` (PyPI, transitive) | **Fixed:** `1d365e17e10d72d0b7876316fc7b9ca0eebdd38d`

A vulnerability was identified in the kjd/idna library, specifically within the `idna.encode()` function, affecting version 3.6. The issue arises from the function's handling of crafted input strings, which can lead to quadratic complexity and consequently, a denial of service condition. This vulnerability is triggered by a crafted input that causes the `idna.encode()` function to process the input with considerable computational load, significantly increasing the processing time in a quadratic manner relative to the input size.

**Contextual Analysis:** A vulnerability was identified in the kjd/idna library, specifically within the `idna.encode()` function, affecting version 3.6. The issue arises from the function's handling of crafted input strings, which can lead to quadratic complexity and consequently, a denial of service condition. This vulnerability is triggered by a crafted input that causes the `idna.encode()` function to process the input with considerable computational load, significantly increasing the processing time in a quadratic manner relative to the input size.

**Remediation:** Upgrade idna from 2.7.0 to 1d365e17e10d72d0b7876316fc7b9ca0eebdd38d or later.

**References:** https://github.com/advisories/GHSA-jjg7-2v4v-x38h, https://github.com/kjd/idna, https://github.com/kjd/idna/commit/1d365e17e10d72d0b7876316fc7b9ca0eebdd38d, https://github.com/kjd/idna/security/advisories/GHSA-jjg7-2v4v-x38h

### 16. [MEDIUM] idna 2.7.0 (CVE-2026-45409)

- **Finding ID:** `osv-e4b0f50713f1`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-1333
- **Advisories:** CVE-2026-45409, GHSA-65pc-fj4g-8rjx
- **Dependency:** `idna==2.7.0` (PyPI, transitive) | **Fixed:** `3.15`

Internationalized Domain Names in Applications (IDNA) for Python provides support for Internationalized Domain Names in Applications (IDNA) and Unicode IDNA Compatibility Processing. In versions prior to 3.15, payloads such as `"\u0660" * N` or `"\u30fb" * N + "\u6f22"` utilize the `valid_contexto` function prior to length rejection, and for high values of `N` will take a long time to process. This is the same issue as CVE-2024-3651, however the original remediation in 2024 was not a complete fix. A specially crafted argument to the `idna.encode()` function could consume significant resources. This may lead to a denial-of-service. Starting in version 3.14, the function rejects long inputs as soon as practicable prior to any further processing to minimize resource consumption. In version 3.

**Contextual Analysis:** Internationalized Domain Names in Applications (IDNA) for Python provides support for Internationalized Domain Names in Applications (IDNA) and Unicode IDNA Compatibility Processing. In versions prior to 3.15, payloads such as `"\u0660" * N` or `"\u30fb" * N + "\u6f22"` utilize the `valid_contexto` function prior to length rejection, and for high values of `N` will take a long time to process. This is the same issue as CVE-2024-3651, however the original remediation in 2024 was not a complete fix. A specially crafted argument to the `idna.encode()` function could consume significant resources. This may lead to a denial-of-service. Starting in version 3.14, the function rejects long inputs as soon as practicable prior to any further processing to minimize resource consumption. In version 3.

**Remediation:** Upgrade idna from 2.7.0 to 3.15 or later.

**References:** https://github.com/kjd/idna, https://github.com/kjd/idna/security/advisories/GHSA-65pc-fj4g-8rjx, https://github.com/pypa/advisory-database/tree/main/vulns/idna/PYSEC-2026-215.yaml, https://nvd.nist.gov/vuln/detail/CVE-2026-45409

### 17. [MEDIUM] urllib3 1.23.0 (CVE-2019-11236)

- **Finding ID:** `osv-2bdf071d5494`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-93
- **Advisories:** CVE-2019-11236, GHSA-r64q-w8jr-g9qp
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `1.24.3`

In the urllib3 library through 1.24.1 for Python, CRLF injection is possible if the attacker controls the request parameter.

**Contextual Analysis:** In the urllib3 library through 1.24.1 for Python, CRLF injection is possible if the attacker controls the request parameter.

**Remediation:** Upgrade urllib3 from 1.23.0 to 1.24.3 or later.

**References:** https://github.com/urllib3/urllib3/issues/1553, https://lists.debian.org/debian-lts-announce/2019/06/msg00016.html, https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/R62XGEYPUTXMRHGX5I37EBCGQ5COHGKR/, https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/TBI45HO533KYHNB5YRO43TBYKA3E3VRL/

### 18. [MEDIUM] urllib3 1.23.0 (CVE-2020-26137)

- **Finding ID:** `osv-7074dd060bf8`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-74
- **Advisories:** CVE-2020-26137, GHSA-wqvq-5m8c-6g24
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `1dd69c5c5982fae7c87a620d487c2ebf7a6b436b`

urllib3 before 1.25.9 allows CRLF injection if the attacker controls the HTTP request method, as demonstrated by inserting CR and LF control characters in the first argument of putrequest(). NOTE: this is similar to CVE-2020-26116.

**Contextual Analysis:** urllib3 before 1.25.9 allows CRLF injection if the attacker controls the HTTP request method, as demonstrated by inserting CR and LF control characters in the first argument of putrequest(). NOTE: this is similar to CVE-2020-26116.

**Remediation:** Upgrade urllib3 from 1.23.0 to 1dd69c5c5982fae7c87a620d487c2ebf7a6b436b or later.

**References:** https://bugs.python.org/issue39603, https://github.com/advisories/GHSA-wqvq-5m8c-6g24, https://github.com/pypa/advisory-database/tree/main/vulns/urllib3/PYSEC-2020-148.yaml, https://github.com/urllib3/urllib3/commit/1dd69c5c5982fae7c87a620d487c2ebf7a6b436b

### 19. [MEDIUM] urllib3 1.23.0 (CVE-2018-25091)

- **Finding ID:** `osv-4e648eb4f075`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-200, CWE-601
- **Advisories:** CVE-2018-25091, GHSA-gwvm-45gx-3cf8
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `adb358f8e06865406d1f05e581a16cbea2136fbc`

urllib3 before 1.24.2 does not remove the authorization HTTP header when following a cross-origin redirect (i.e., a redirect that differs in host, port, or scheme). This can allow for credentials in the authorization header to be exposed to unintended hosts or transmitted in cleartext. NOTE: this issue exists because of an incomplete fix for CVE-2018-20060 (which was case-sensitive).

**Contextual Analysis:** urllib3 before 1.24.2 does not remove the authorization HTTP header when following a cross-origin redirect (i.e., a redirect that differs in host, port, or scheme). This can allow for credentials in the authorization header to be exposed to unintended hosts or transmitted in cleartext. NOTE: this issue exists because of an incomplete fix for CVE-2018-20060 (which was case-sensitive).

**Remediation:** Upgrade urllib3 from 1.23.0 to adb358f8e06865406d1f05e581a16cbea2136fbc or later.

**References:** https://github.com/pypa/advisory-database/tree/main/vulns/urllib3/PYSEC-2023-207.yaml, https://github.com/urllib3/urllib3, https://github.com/urllib3/urllib3/commit/adb358f8e06865406d1f05e581a16cbea2136fbc, https://github.com/urllib3/urllib3/compare/1.24.1...1.24.2

### 20. [MEDIUM] urllib3 1.23.0 (CVE-2023-45803)

- **Finding ID:** `osv-0b07f0315a20`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-200
- **Advisories:** CVE-2023-45803, GHSA-g4mx-q9vg-27p4
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `4e98d57809dacab1cbe625fddeec1a290c478ea9`

urllib3 is a user-friendly HTTP client library for Python. urllib3 previously wouldn't remove the HTTP request body when an HTTP redirect response using status 301, 302, or 303 after the request had its method changed from one that could accept a request body (like `POST`) to `GET` as is required by HTTP RFCs. Although this behavior is not specified in the section for redirects, it can be inferred by piecing together information from different sections and we have observed the behavior in other major HTTP client implementations like curl and web browsers. Because the vulnerability requires a previously trusted service to become compromised in order to have an impact on confidentiality we believe the exploitability of this vulnerability is low. Additionally, many users aren't putting sensit

**Contextual Analysis:** urllib3 is a user-friendly HTTP client library for Python. urllib3 previously wouldn't remove the HTTP request body when an HTTP redirect response using status 301, 302, or 303 after the request had its method changed from one that could accept a request body (like `POST`) to `GET` as is required by HTTP RFCs. Although this behavior is not specified in the section for redirects, it can be inferred by piecing together information from different sections and we have observed the behavior in other major HTTP client implementations like curl and web browsers. Because the vulnerability requires a previously trusted service to become compromised in order to have an impact on confidentiality we believe the exploitability of this vulnerability is low. Additionally, many users aren't putting sensit

**Remediation:** Upgrade urllib3 from 1.23.0 to 4e98d57809dacab1cbe625fddeec1a290c478ea9 or later.

**References:** https://github.com/urllib3/urllib3/commit/4e50fbc5db74e32cabd5ccc1ab81fc103adfe0b3, https://github.com/urllib3/urllib3/commit/4e98d57809dacab1cbe625fddeec1a290c478ea9, https://github.com/urllib3/urllib3/commit/b594c5ceaca38e1ac215f916538fb128e3526a36, https://github.com/urllib3/urllib3/security/advisories/GHSA-g4mx-q9vg-27p4

### 21. [MEDIUM] urllib3 1.23.0 (CVE-2024-37891)

- **Finding ID:** `osv-a56252d46c7b`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-669
- **Advisories:** CVE-2024-37891, GHSA-34jh-p97f-mpxf
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `1.26.19`

urllib3's Proxy-Authorization request header isn't stripped during cross-origin redirects

**Contextual Analysis:** urllib3's Proxy-Authorization request header isn't stripped during cross-origin redirects

**Remediation:** Upgrade urllib3 from 1.23.0 to 1.26.19 or later.

**References:** https://github.com/urllib3/urllib3, https://github.com/urllib3/urllib3/commit/40b6d1605814dd1db0a46e202d6e56f2e4c9a468, https://github.com/urllib3/urllib3/commit/accff72ecc2f6cf5a76d9570198a93ac7c90270e, https://github.com/urllib3/urllib3/security/advisories/GHSA-34jh-p97f-mpxf

### 22. [MEDIUM] urllib3 1.23.0 (CVE-2025-50181)

- **Finding ID:** `osv-665579ce204e`
- **Category:** `dependency` | **Source(s):** `osv-scanner`
- **Validation:** `confirmed` (confidence: `0.88`)
- **Location:** `requirements.txt`
- **CWE:** CWE-601
- **Advisories:** CVE-2025-50181, GHSA-pq67-6m6q-mj2v
- **Dependency:** `urllib3==1.23.0` (PyPI, transitive) | **Fixed:** `2.5.0`

urllib3 redirects are not disabled when retries are disabled on PoolManager instantiation

**Contextual Analysis:** urllib3 redirects are not disabled when retries are disabled on PoolManager instantiation

**Remediation:** Upgrade urllib3 from 1.23.0 to 2.5.0 or later.

**References:** https://github.com/urllib3/urllib3, https://github.com/urllib3/urllib3/commit/f05b1329126d5be6de501f9d1e3e36738bc08857, https://github.com/urllib3/urllib3/releases/tag/2.5.0, https://github.com/urllib3/urllib3/security/advisories/GHSA-pq67-6m6q-mj2v

## Prioritized Recommendations

1. Upgrade pyyaml from 5.3.1 to 5.4 or later.
1. Remove the secret from source control, rotate/revoke it immediately, and load credentials from environment variables or a secret manager.
1. Remove secret from repository, rotate immediately, and use environment variables or a secret manager.
1. Upgrade requests from 2.19.1 to c45d7c49ea75133e52ab22a8e9e13173938e36ff or later.
1. Upgrade urllib3 from 1.23.0 to 1.24.2 or later.
1. Upgrade urllib3 from 1.23.0 to 644124ecd0b6e417c527191f866daa05a5a2056d or later.
1. Upgrade urllib3 from 1.23.0 to 2.7.0 or later.
1. Upgrade urllib3 from 1.23.0 to 2.6.0 or later.

## Knowledge Graph Summary

- Triples: **568**
- Turtle export: `D:\RepoShield\reports\samples\ontology\sample_demo_audit.ttl`
