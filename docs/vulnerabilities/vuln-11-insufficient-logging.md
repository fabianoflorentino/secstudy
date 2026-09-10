# Vulnerability #11 — Insufficient Logging

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-778 — Insufficient Logging |
| **Severity** | **Medium–High** (lack of audit trail; hinders incident response) |
| **Project file** | `internal/admin/admin.go` |
| **Functions** | `DeleteResource` — lines 26–32; `ModifyResource` — lines 37–44; `ElevateUserRole` — lines 49–61 |
| **Endpoints** | `POST /api/admin/delete` → `AdminDeleteHandler` (`internal/handler/handler.go:223`) |
| **Related test** | `internal/admin/admin_test.go:28` (`TestVuln11_NoAuditLog*`) |

---

## 1. What it is

**Insufficient Logging** occurs when important security events (accesses,
privileged operations, data changes) are **not recorded** or are recorded
incompletely. Without an audit trail, violations go unnoticed and it is
impossible to investigate or attribute responsibility.

The privileged operations `DeleteResource`, `ModifyResource`, and (partially)
`ElevateUserRole` perform sensitive actions **silently**, without recording:

- **Who** performed the action (actor / `userID`).
- **What** was done (operation type).
- **On which resource** (target).
- **When** (timestamp).
- **Outcome** (success/failure, previous/new values).

---

## 2. Impact

- Unauthorized access (deleting/modifying resources) leaves no trace.
- Inability to **detect, respond to, and attribute** security incidents.
- Violation of compliance and audit requirements (GDPR, SOX, PCI, etc.).

---

## 3. Vulnerable Code (in the project)

`internal/admin/admin.go:26-61`:

```go
func (s *AdminService) DeleteResource(userID int, resourceID string) error {
	_, err := s.db.Exec("DELETE FROM products WHERE id = ?", resourceID)
	if err != nil {
		return fmt.Errorf("failed to delete resource: %w", err)
	}
	return nil   // ← NO LOG OF THE ACTION
}

func (s *AdminService) ModifyResource(userID int, resourceID, field, value string) error {
	query := fmt.Sprintf("UPDATE products SET %s = ? WHERE id = ?", field)
	_, err := s.db.Exec(query, value, resourceID)
	if err != nil {
		return fmt.Errorf("failed to modify resource: %w", err)
	}
	return nil   // ← NO LOG OF THE ACTION
}

func (s *AdminService) ElevateUserRole(adminID, targetUserID int, newRole string) error {
	if newRole != "admin" && newRole != "analyst" && newRole != "user" {
		return errors.New("invalid role")
	}

	_, err := s.db.Exec("UPDATE users SET role = ? WHERE id = ?", newRole, targetUserID)
	if err != nil {
		return fmt.Errorf("failed to elevate user: %w", err)
	}

	s.logger.Printf("User %d role changed to %s", targetUserID, newRole) // ← partial log (no adminID, no outcome)
	return nil
}
```

> Note: `ModifyResource` also concatenates `field` into the query (possible
> **SQL injection** on top — see vuln-09) and does not apply a column whitelist.

---

## 4. How to Fix

### 4.1 Log every privileged event

Use **structured logging** (e.g., `log/slog`) recording actor, action, target,
timestamp, and outcome:

```go
func (s *AdminService) DeleteResource(userID int, resourceID string) error {
	s.logger.Printf("AUDIT action=delete actor=%d resource=%s at=%s",
		userID, resourceID, time.Now().UTC().Format(time.RFC3339))
	_, err := s.db.Exec("DELETE FROM products WHERE id = ?", resourceID)
	if err != nil {
		s.logger.Printf("AUDIT action=delete actor=%d resource=%s result=error err=%v",
			userID, resourceID, err)
		return fmt.Errorf("failed to delete resource: %w", err)
	}
	s.logger.Printf("AUDIT action=delete actor=%d resource=%s result=success", userID, resourceID)
	return nil
}
```

With `log/slog`:

```go
logger.Info("admin.delete",
	"actor", userID,
	"resource", resourceID,
	"result", "success",
	"ts", time.Now().UTC(),
)
```

### 4.2 Record in a persistent trail (database)

For forensic auditing, record events in an audit table (immutable /
append-only), not just stdout:

```sql
CREATE TABLE IF NOT EXISTS audit_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts TEXT NOT NULL,
	actor_id INTEGER NOT NULL,
	action TEXT NOT NULL,
	target TEXT,
	details TEXT
);
```

### 4.3 Best practices

- Also log **authentication failures**, attempts, and denials (essential for
  detecting attacks).
- **Never log secrets** (passwords, tokens, hashes, personal data) — see the
  `golang-security` skill (logging.md).
- Logs must have **correlation** (`request-id`, `session-id`) and be protected
  against tampering.
- Meet retention requirements defined by the security policy.