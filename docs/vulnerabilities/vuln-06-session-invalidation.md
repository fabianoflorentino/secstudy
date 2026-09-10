# Vulnerability #6 — Improper Session Invalidation

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-613 — Insufficient Session Expiration / Improper Session Invalidation |
| **Severity** | **High** (session hijacking after logout) |
| **Project file** | `internal/auth/auth.go` |
| **Function** | `Logout` — lines 116–130 |
| **Endpoint** | `POST /api/logout` → `LogoutHandler` (`internal/handler/handler.go:66`) |
| **Related test** | `internal/auth/auth_test.go:91` (`TestVuln06_*`) |

---

## 1. What it is

**Improper session invalidation** happens when logout does not completely destroy
the session, leaving it still usable.

The logout function only marks the session as `Active = false` and **keeps it in
the session map**:

```go
session.Active = false
sessions[sessionID] = session
```

This is insufficient because:

1. **The session remains in memory** — it can be reused if the attacker already
   has the session ID.
2. **The map is not cleaned up** — the correct approach is
   `delete(sessions, sessionID)`.
3. **No token revocation** (e.g., JWT) — an issued token stays valid even after
   "logout".

---

## 2. Impact

- **Session hijacking:** an attacker who intercepted the session ID can keep
  using the session even after the user "logged out".
- Leaked sessions remain valid indefinitely.
- Failure to meet session-expiration compliance requirements.

---

## 3. Vulnerable Code (in the project)

`internal/auth/auth.go:116-130`:

```go
func (s *AuthService) Logout(sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, exists := s.sessions[sessionID]
	if !exists {
		return errors.New("session not found")
	}

	// VULNERABILITY #6: Session is deactivated but NOT deleted
	session.Active = false
	s.sessions[sessionID] = session // BUG: session data remains in memory

	return nil
}
```

`ValidateSession` (`internal/auth/auth.go:92-111`) still accepts the session if
`Active == true` — but the main risk is the key remaining in the map and the
session being able to be **reactivated** or reused.

---

## 4. How to Fix

### 4.1 Remove the session from storage

```go
func (s *AuthService) Logout(sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.sessions[sessionID]; !exists {
		return errors.New("session not found")
	}

	delete(s.sessions, sessionID) // ← actually removes the session

	return nil
}
```

### 4.2 Revoke issued tokens (JWT / API keys)

- Maintain a **blacklist** or `revoked` list in the database and check it before
  validating stateful tokens (JWT).
- Reduce the `MaxAge` / TTL of tokens and rotate them periodically.

### 4.3 Additional best practices

- Invalidate **all** of the user's sessions when changing passwords or when
  compromise is suspected.
- Expire the cookie in the browser (already done in `LogoutHandler` via
  `MaxAge: -1`), but **the backend must also invalidate**.
- Log the logout event for auditing (see vuln-11).