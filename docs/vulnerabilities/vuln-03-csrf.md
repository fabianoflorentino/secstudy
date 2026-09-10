# Vulnerability #3 — Cross-Site Request Forgery (CSRF)

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-352 — Cross-Site Request Forgery |
| **Severity** | **High** (unauthorized transactions on behalf of the user) |
| **Project file** | `internal/transfer/transfer.go` |
| **Function** | `ProcessTransfer` — lines 24–57 |
| **Endpoint** | `POST /api/transfer` → `TransferHandler` (`internal/handler/handler.go:119`) |
| **Related test** | `internal/transfer/transfer_test.go:25` (`TestVuln03_*`) |

---

## 1. What it is

**CSRF** exploits the trust the server places in the user's browser. A malicious
site makes the victim's browser fire requests to the application using the
victim's cookies/session — without the user realizing it.

The transfer endpoint processes **financial operations** without validating any
CSRF protection:

- No **CSRF token** in the request body.
- No **`Origin`** or **`Referer`** header validation.
- No **double-submit cookie pattern**.

Even though the session cookie uses `SameSite: StrictMode`
(`internal/handler/handler.go:54`), the lack of dedicated CSRF protection allows
an attacker to forge transfer requests from a malicious site.

---

## 2. Impact

- **Unauthorized financial transfers** executed on behalf of the authenticated
  user.
- Financial loss and reputation damage.

---

## 3. Vulnerable Code (in the project)

`internal/transfer/transfer.go:24-57`:

```go
func (s *TransferService) ProcessTransfer(userID int, toAccount string, amount float64) (string, error) {
	if amount <= 0 {
		return "", errors.New("invalid amount")
	}

	var walletID string
	err := s.db.QueryRow("SELECT id FROM wallets WHERE user_id = ? AND status = 'ACTIVE'", userID).Scan(&walletID)
	if err != nil {
		return "", errors.New("wallet not found")
	}

	var balance int64
	err = s.db.QueryRow("SELECT balance FROM wallets WHERE id = ?", walletID).Scan(&balance)
	if err != nil {
		return "", errors.New("failed to read balance")
	}

	if int64(amount) > balance {
		return "", errors.New("insufficient funds")
	}

	_, err = s.db.Exec("UPDATE wallets SET balance = balance - ? WHERE id = ?", int64(amount), walletID)
	if err != nil {
		return "", fmt.Errorf("failed to debit: %w", err)
	}

	_, err = s.db.Exec("UPDATE wallets SET balance = balance + ? WHERE id = ?", int64(amount), toAccount)
	if err != nil {
		return "", fmt.Errorf("failed to credit: %w", err)
	}

	receipt := fmt.Sprintf("xfer-%d", time.Now().UnixNano())
	return receipt, nil
}
```

**Vulnerable point:** no CSRF token or request-origin validation before debiting/crediting amounts.

---

## 4. How to Fix

### 4.1 Validate the origin (lightweight layer)

In the handler, verify `Origin`/`Referer` against the list of allowed domains:

```go
func isSameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // allow only if the endpoint also requires a CSRF token
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return parsed.Host == r.Host
}
```

### 4.2 Issue and validate a per-session CSRF token

| Flow | Action |
|---|---|
| **Login** | Generate a random CSRF token (`crypto/rand`), associate it with the session, and return it to the client. |
| **Request** | Client sends the token in the `X-CSRF-Token` header. |
| **Validation** | Compare in **constant time** (`crypto/subtle.ConstantTimeCompare`, see `internal/timing/timing.go:23`) before processing. |

```go
if !timing.CompareToken(r.Header.Get("X-CSRF-Token"), session.CSRFToken) {
	http.Error(w, "Invalid CSRF token", http.StatusForbidden)
	return
}
```

### 4.3 Defense in depth

- Keep `HttpOnly`, `Secure`, and `SameSite` on the session cookie.
- Consider the **double-submit cookie pattern** for SPAs.
- Require re-authentication (OTP/password) for high-value operations.

---

## 5. Summary / Checklist

- [ ] Validate `Origin`/`Referer` on sensitive mutations.
- [ ] Issue a per-session CSRF token and validate it with constant-time comparison.
- [ ] Keep the cookie with `HttpOnly` + `Secure` + `SameSite`.
- [ ] Require re-authentication for high-value financial operations.