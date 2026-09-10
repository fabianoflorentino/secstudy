# Vulnerability #15 — Vulnerable and Outdated Components

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-1104 — Use of Unmaintained Third Party Components / CWE-1395 — Dependency on Vulnerable Third-Party Component |
| **Severity** | **High** (supply-chain risk and unpatched CVEs) |
| **Project file** | `go.mod` |
| **Runtime usage** | dependencies of the module `github.com/fabianoflorentino/secstudy` |
| **Related test** | documented in the README as `TestVuln15_*` (conceptual in `go.mod`) |

---

## 1. What it is

**Vulnerable and outdated components** occur when the application depends on
libraries with **unpinned versions** (`latest`), **old/discontinued** versions, or
with **known CVEs** that are not patched.

A common example is a `go.mod` with dependencies using `latest`:

```go
// require (
//     github.com/gin-gonic/gin v1.9.1
//     gorm.io/gorm v1.25.2
//     github.com/gorilla/mux latest        ← DANGEROUS
//     gorm.io/driver/postgres latest        ← DANGEROUS
//     github.com/golang-jwt/jwt/v4 latest   ← DANGEROUS
//     go.uber.org/zap latest                ← DANGEROUS
// )
```

**Why `latest` is dangerous:**

1. **Unstable versions** — breaking changes that break the application.
2. **Introduced vulnerabilities** — new versions can carry CVEs (or not fix any).
3. **Reproducibility** — builds are not reproducible across environments.
4. **Compliance** — regulations (e.g., HIPAA for healthcare) require dependency
   version control.
5. **Supply chain** — if a package is compromised, the application automatically
   downloads the malicious version.

---

## 2. Impact

- **Supply-chain attack**: compromised dependency delivered automatically to builds.
- **Known CVEs** exploitable without update.
- **Non-reproducible builds** (prod/dev diverge) → hard to audit what runs in production.
- Non-compliance with dependency governance requirements.

---

## 3. Code in the Project (current go.mod)

The current `go.mod` already has a **pinned version** — an example of what to keep:

`go.mod`:

```
module github.com/fabianoflorentino/secstudy

go 1.27.0

require github.com/mattn/go-sqlite3 v1.14.52
```

Still, the process must **stay active**: keep `go.sum`, run scanners, and update
in a controlled way.

---

## 4. How to Fix

### 4.1 Pin exact versions

Always use **specific pinned versions** in `go.mod` (never `latest`), and
**commit `go.sum`** to lock dependency hashes:

```bash
go get github.com/mattn/go-sqlite3@v1.14.52
go mod tidy
# go.sum must be committed
```

### 4.2 Automate controlled updates

- **Dependabot / Renovate** to open upgrade PRs with automated tests.
- Human review of version changes before merge.

### 4.3 Scan vulnerabilities continuously

```bash
# Scan CVEs in dependencies (govulncheck)
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...

# Complementary SAST
go get -tool github.com/securego/gosec/v2/cmd/gosec@latest
go tool gosec ./...
```

Integrate the scanners into CI (governed build, `go.sum` diffs, CVE alerts).

### 4.4 Monitor components

- Follow releases and security advisories of dependencies.
- Remove/replace **discontinued** dependencies.
- Keep `go` updated (new toolchains fix CVEs in the runtime/standard library).

---

## 5. Summary / Checklist

- [ ] **Pinned** versions (no `latest`) and `go.sum` committed.
- [ ] Dependabot/Renovate enabled with automated tests.
- [ ] `govulncheck ./...` in CI and locally.
- [ ] Update toolchain and dependencies on a defined schedule.
- [ ] Replace discontinued components.