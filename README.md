# Security Vulnerabilities PoC

A real-world REST API demonstrating **15 security vulnerabilities** using **TDD** and lightweight **SOLID** principles. This is a pilot/learning project built as a single cohesive Go application backed by SQLite.

## Quick Start

```bash
# Run all tests (demonstrates all vulnerabilities)
go test -v -race ./...

# Start the vulnerable server
go run .

# Healthy usage example
curl -X POST localhost:8080/api/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"password"}' -i
```

## Vulnerabilities Demonstrated

> **Study documentation:** see [`docs/vulnerabilities/`](./docs/vulnerabilities/)
> for a **research & learning guide** — one document per vulnerability
> (concept, CWE, impact, vulnerable code, and fix).

| # | CWE | Vulnerable File | Test |
|---|-----|-----------------|------|
| 1 | Improper Authentication | `auth.go` | `TestVuln01_*` |
| 2 | Race Condition | `wallet.go` | `TestVuln02_*` |
| 3 | Cross-Site Request Forgery | `transfer.go` | `TestVuln03_*` |
| 4 | Deserialization of Untrusted Data | `decoder.go` | `TestVuln04_*` |
| 5 | Path Traversal | `files.go` | `TestVuln05_*` |
| 6 | Improper Session Invalidation | `auth.go` | `TestVuln06_*` |
| 7 | Broken Access Control | `files.go` | `TestVuln07_*` |
| 8 | Code Injection | `template_eval.go` | `TestVuln08_*` |
| 9 | SQL Injection | `search.go` | `TestVuln09_*` |
| 10 | Timing Attack / Insecure Design | `timing.go` | `TestVuln10_*` |
| 11 | Insufficient Logging | `admin.go` | `TestVuln11_*` |
| 12 | Security Misconfiguration | `db.go` | `TestVuln12_*` |
| 13 | Server-Side Request Forgery | `fetch.go` | `TestVuln13_*` |
| 14 | Data Integrity Failures | `main.go` (plugin) | `TestVuln14_*` |
| 15 | Vulnerable/Outdated Components | `go.mod` (conceptual) | `TestVuln15_*` |

## Code Organization (SOLID applied lightly)

```
security_vulns/
├── go.mod          # Dependencies
├── db.go           # SQLite setup + migrations + seed (#12)
├── models.go       # Data structures (Single Responsibility)
├── auth.go         # Auth + session management (#1, #6)
├── middleware.go   # AuthMiddleware (single responsibility)
├── wallet.go       # Wallet operations (#2 - race condition)
├── transfer.go     # Money transfers (#3 - CSRF)
├── files.go        # File management (#5, #7)
├── search.go       # Product search (#9 - SQL injection)
├── template_eval.go # Template evaluation (#8 - code injection)
├── admin.go        # Admin operations (#11 - logging)
├── fetch.go        # URL fetching (#13 - SSRF)
├── timing.go       # Secure/constant-time comparison (#10)
├── decoder.go      # Deserialization (#4)
├── main.go         # REST API wiring
└── main_test.go    # All TDD tests
```

**SOLID notes:**
- **Single Responsibility:** each file handles one concern (auth, wallet, files, search, etc.)
- **Open/Closed:** services can be extended without modification via interfaces
- **Liskov Substitution / Interface Segregation:** small focused interfaces (`AuthProvider`, `WalletRepository`)
- **Dependency Inversion:** handlers depend on abstractions (interfaces), not concrete types

## TDD Approach

Tests were written to **demonstrate** each vulnerability. When the vulnerability is present, the test **passes** (confirming the flaw). When you apply the documented **FIX**, the test should **fail** — proving the vulnerability was removed.

Each vulnerable function includes:
- A detailed comment explaining **why** it's vulnerable
- The **attack scenario**
- The **FIX** (shown in code comments or a sibling `*Safe` function)

## The 15 Vulnerabilities Explained

| # | Vulnerability | Location | What's Wrong | FIX | Study |
|---|---|---|---|---|---|
| 1 | Improper Authentication | `internal/auth/auth.go:Authenticate` | Accepts hardcoded passwords (`"password"`, `"password123"`); the stored password hash is never verified. | Remove hardcoded checks, use `bcrypt.CompareHashAndPassword`, add account lockout. | [vuln-01](./docs/vulnerabilities/vuln-01-improper-authentication.md) |
| 2 | Race Condition | `internal/wallet/wallet.go:LoadAndPay` | Load-then-pay is not atomic; concurrent requests read the same balance and both succeed → double-spend. | Wrap in a DB transaction (`BEGIN`/`COMMIT`) or hold a mutex. | [vuln-02](./docs/vulnerabilities/vuln-02-race-condition.md) |
| 3 | Cross-Site Request Forgery | `internal/transfer/transfer.go:ProcessTransfer` | Money transfers execute without validating a CSRF token or `Origin`/`Referer` header. | Validate a CSRF token per session; check `Origin`. | [vuln-03](./docs/vulnerabilities/vuln-03-csrf.md) |
| 4 | Deserialization of Untrusted Data | `internal/decoder/decoder.go:DecodeCredentialsLegacy` | gob decoder has no size limit and no schema validation → memory exhaustion / decoder exploits. | `io.LimitReader`, validate fields, prefer strict JSON. | [vuln-04](./docs/vulnerabilities/vuln-04-deserialization.md) |
| 5 | Path Traversal | `internal/files/files.go:UploadFile` | Paths built by string concatenation; `..` not sanitized → write/read outside the intended directory. | `filepath.Join` + `Clean` + `HasPrefix(webRoot)` validation; reject `..`. | [vuln-05](./docs/vulnerabilities/vuln-05-path-traversal.md) |
| 6 | Improper Session Invalidation | `internal/auth/auth.go:Logout` | Logout sets `Active = false` but does not delete the session → session data persists in memory. | `delete(s.sessions, sessionID)`, revoke JWT via blacklist. | [vuln-06](./docs/vulnerabilities/vuln-06-session-invalidation.md) |
| 7 | Broken Access Control | `internal/files/files.go:DownloadFile` | Serves files by ID without checking that the requester is the owner. | Verify `file.OwnerID == requestingUserID` (see `DownloadFileWithAuth`). | [vuln-07](./docs/vulnerabilities/vuln-07-broken-access-control.md) |
| 8 | Code Injection | `internal/templateeval/templateeval.go:Evaluate` | User-provided `FuncDefs` are parsed and executed as Go templates → arbitrary code execution. | Remove custom function support or whitelist safe template funcs. | [vuln-08](./docs/vulnerabilities/vuln-08-code-injection.md) |
| 9 | SQL Injection | `internal/search/search.go:SearchProducts` | User input concatenated directly into SQL string. | Parameterized queries (see `SearchProductsSafe`). | [vuln-09](./docs/vulnerabilities/vuln-09-sql-injection.md) |
| 10 | Timing Attack / Insecure Design | `internal/timing/timing.go:CompareDocumentOwner` | `==` short-circuits, leaking timing → attacker can recover ownership info. | `subtle.ConstantTimeEq` (see `CompareDocumentOwnerSafe`). | [vuln-10](./docs/vulnerabilities/vuln-10-timing-attack.md) |
| 11 | Insufficient Logging | `internal/admin/admin.go` | Privileged operations (delete, modify, elevate roles) execute without audit trail. | Log actor, action, target, timestamp, result for all privileged operations. | [vuln-11](./docs/vulnerabilities/vuln-11-insufficient-logging.md) |
| 12 | Security Misconfiguration | `internal/database/database.go` | Hardcoded DB credentials, `SSLMode: "disable"`, plaintext password in config. | Environment variables/secrets manager, enable TLS, rotate credentials. | [vuln-12](./docs/vulnerabilities/vuln-12-security-misconfiguration.md) |
| 13 | Server-Side Request Forgery | `internal/fetch/fetch.go:FetchURL` | Fetches any user-provided URL with no host validation → access internal services/metadata. | Validate host against allowlist, block private IPs (see `FetchURLSafe`). | [vuln-13](./docs/vulnerabilities/vuln-13-ssrf.md) |
| 14 | Software and Data Integrity Failures | `internal/handler/handler.go:PluginLoadHandler` | Plugins loaded from user-controlled paths with no signature/hash verification. | Verify signature, hash, pin trusted plugin directories. | [vuln-14](./docs/vulnerabilities/vuln-14-data-integrity.md) |
| 15 | Vulnerable and Outdated Components | `go.mod` | Using `latest` in dependency versions → unpredictable breaking changes / supply-chain risk. | Pin exact versions, use dependabot/renovate, commit `go.sum`. | [vuln-15](./docs/vulnerabilities/vuln-15-outdated-components.md) |

## REST Endpoints

| Method | Path | Vulnerability |
|--------|------|---------------|
| POST | `/api/login` | #1 |
| POST | `/api/logout` | #6 |
| POST | `/api/wallet/load` | #2 |
| POST | `/api/transfer` | #3 |
| POST | `/api/decode` | #4 |
| POST | `/api/files/upload?dir=&file=` | #5 |
| GET | `/api/files/{id}` | #7 |
| POST | `/api/evaluate` | #8 |
| GET | `/api/search?category=&min_price=&max_price=` | #9 |
| POST | `/api/documents/{id}` | #10 |
| POST | `/api/admin/delete` | #11 |
| GET | `/api/fetch?url=` | #13 |
| POST | `/api/plugin` | #14 |

## License

Educational pilot project — do not use in production.
