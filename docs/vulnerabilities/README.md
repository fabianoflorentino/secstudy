# Vulnerabilities — Research & Learning Guide

This directory is the **security application research and learning source** of the
project. Each vulnerability — identified by its CWE — has **a dedicated document**
explaining the concept, the impact, and the fix based on real code examples.

For each vulnerability you will find:

1. **What it is** — the concept and explanation of the flaw (aligned with CWE/OWASP).
2. **Impact** — attack scenario and severity (DREAD).
3. **Vulnerable code** — real example present in the project (with file and line).
4. **How to fix** — step-by-step and secure code (including the `*Safe` variants already in the codebase).
5. **Related test** — the TDD test that demonstrates the vulnerability.

---

## Vulnerability Index

| # | Vulnerability | CWE | Project File | Document |
|---|---|---|---|---|
| 1 | [Improper Authentication](#) | CWE-287 | `internal/auth/auth.go` | [vuln-01](./vuln-01-improper-authentication.md) |
| 2 | [Race Condition](#) | CWE-362 | `internal/wallet/wallet.go` | [vuln-02](./vuln-02-race-condition.md) |
| 3 | [Cross-Site Request Forgery](#) | CWE-352 | `internal/transfer/transfer.go` | [vuln-03](./vuln-03-csrf.md) |
| 4 | [Deserialization of Untrusted Data](#) | CWE-502 | `internal/decoder/decoder.go` | [vuln-04](./vuln-04-deserialization.md) |
| 5 | [Path Traversal](#) | CWE-22 | `internal/files/files.go` | [vuln-05](./vuln-05-path-traversal.md) |
| 6 | [Improper Session Invalidation](#) | CWE-613 | `internal/auth/auth.go` | [vuln-06](./vuln-06-session-invalidation.md) |
| 7 | [Broken Access Control](#) | CWE-639 | `internal/files/files.go` | [vuln-07](./vuln-07-broken-access-control.md) |
| 8 | [Code Injection](#) | CWE-94 | `internal/templateeval/templateeval.go` | [vuln-08](./vuln-08-code-injection.md) |
| 9 | [SQL Injection](#) | CWE-89 | `internal/search/search.go` | [vuln-09](./vuln-09-sql-injection.md) |
| 10 | [Timing Attack / Insecure Design](#) | CWE-208 | `internal/timing/timing.go` | [vuln-10](./vuln-10-timing-attack.md) |
| 11 | [Insufficient Logging](#) | CWE-778 | `internal/admin/admin.go` | [vuln-11](./vuln-11-insufficient-logging.md) |
| 12 | [Security Misconfiguration](#) | CWE-16 | `internal/database/database.go` | [vuln-12](./vuln-12-security-misconfiguration.md) |
| 13 | [Server-Side Request Forgery](#) | CWE-918 | `internal/fetch/fetch.go` | [vuln-13](./vuln-13-ssrf.md) |
| 14 | [Software and Data Integrity Failures](#) | CWE-353 | `internal/handler/handler.go` | [vuln-14](./vuln-14-data-integrity.md) |
| 15 | [Vulnerable and Outdated Components](#) | CWE-1104 | `go.mod` | [vuln-15](./vuln-15-outdated-components.md) |

> **Note on TDD:** each test in `internal/*/*_test.go` **passes** while the
> vulnerability exists (confirming the flaw). Once you apply the documented fix,
> the test starts **failing** — proving the vulnerability was removed
> (see `README.md` at the project root).