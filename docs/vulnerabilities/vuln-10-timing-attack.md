# Vulnerability #10 — Timing Attack / Insecure Design

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-208 — Observable Timing Discrepancy |
| **Severity** | **Medium** (information leak through response timing) |
| **Project file** | `internal/timing/timing.go` |
| **Function** | `CompareDocumentOwner` — lines 13–15 |
| **Endpoint** | `POST /api/documents/{id}` → `DocumentHandler` (`internal/handler/handler.go:278`) |
| **Related test** | `internal/timing/timing_test.go:8` (`TestVuln10_*`) |

---

## 1. What it is

A **timing attack** exploits the difference in the **execution time** of an
operation to leak secret information (without even breaking cryptography).

The `CompareDocumentOwner` function uses the standard `==` comparison:

```go
return docOwnerID == userID
```

The `==` comparison **returns faster when the first bytes differ**
(short-circuit). An attacker who measures the response time can guess the
`OwnerID` **byte by byte**, discovering information about protected document
ownership.

The secure version uses `crypto/subtle.ConstantTimeEq`, which performs the
comparison in **constant time**, regardless of where the values differ.

---

## 2. Impact

- Incremental leak of the `OwnerID` value (each guessed position increases the
  attacker's confidence).
- Over time, revelation of document ownership/metadata without authorization.
- In real systems, the same pattern affects comparison of **tokens, hashes,
  passwords, and cookies**.

---

## 3. Vulnerable Code (in the project)

`internal/timing/timing.go:13-15`:

```go
func CompareDocumentOwner(docOwnerID, userID int) bool {
	return docOwnerID == userID
}
```

Applied in `internal/handler/handler.go:291`:

```go
if !timing.CompareDocumentOwner(ownerID, userID) {
	http.Error(w, "Access denied", http.StatusForbidden)
	return
}
```

---

## 4. How to Fix

### 4.1 Use constant-time comparison

The project already contains the secure variants (`internal/timing/timing.go:18-25`):

```go
import "crypto/subtle"

func CompareDocumentOwnerSafe(docOwnerID, userID int) bool {
	return subtle.ConstantTimeEq(int32(docOwnerID), int32(userID)) == 1
}

func CompareToken(token1, token2 string) bool {
	return subtle.ConstantTimeCompare([]byte(token1), []byte(token2)) == 1
}
```

In the handler, swap the call:

```go
if !timing.CompareDocumentOwnerSafe(ownerID, userID) {
	http.Error(w, "Access denied", http.StatusForbidden)
	return
}
```

### 4.2 Rules for sensitive comparisons

- Use `crypto/subtle.ConstantTimeCompare` for **bytes/strings** (tokens, hashes).
- Use `crypto/subtle.ConstantTimeEq` for **ints**.
- Never use `==`, `bytes.Equal`, or `reflect.DeepEqual` for comparing secrets.

---

## 5. Summary / Checklist

- [ ] Replace `==` with `subtle.ConstantTimeEq` in sensitive ID comparisons.
- [ ] Use `subtle.ConstantTimeCompare` for tokens/hashes.
- [ ] Review other sensitive comparisons in the application (e.g., CSRF tokens
  in the vuln-03 fix).