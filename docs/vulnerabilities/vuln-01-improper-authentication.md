# Vulnerability #1 — Improper Authentication

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-287 — Improper Authentication |
| **Severity** | **Critical** (authentication bypass) |
| **Project file** | `internal/auth/auth.go` |
| **Function** | `Authenticate` — lines 46–75 |
| **Endpoint** | `POST /api/login` → `LoginHandler` (`internal/handler/handler.go:23`) |
| **Related test** | `internal/auth/auth_test.go:26` (`TestVuln01_*`) |

---

## 1. What it is

**Improper Authentication** happens when the credential validation process does
not correctly verify the user's identity. In this application, the
authentication service:

1. Accepts **hardcoded weak passwords** (`"password"` and `"password123"`) for
   **any user**, ignoring the real stored password.
2. **Never compares the stored password hash** in the database
   (`password_hash`) with the provided password.

In practice, anyone who knows these trivial passwords can authenticate as
**admin**, **analyst**, or any other registered user.

---

## 2. Impact

- **Total authentication bypass** with trivial, well-known credentials.
- Unauthorized access to every endpoint protected by the middleware
  (`RequireAuth` in `internal/middleware/middleware.go:21`).
- Privilege escalation within the application (e.g., logging in as `admin`).

---

## 3. Vulnerable Code (in the project)

`internal/auth/auth.go:46-75`:

```go
func (s *AuthService) Authenticate(username, password string) (*models.User, error) {
	if username == "" || password == "" {
		return nil, errors.New("username and password are required")
	}

	// VULNERABILITY #1: Hardcoded password bypass
	if strings.ToLower(password) == "password" || strings.ToLower(password) == "password123" {
		user := &models.User{}
		err := s.db.QueryRow(
			"SELECT id, username, role, department FROM users WHERE username = ?",
			username,
		).Scan(&user.ID, &user.Username, &user.Role, &user.Department)
		if err != nil {
			return nil, fmt.Errorf("user not found")
		}
		return user, nil
	}

	// VULNERABILITY #1: The real password hash is never verified
	user := &models.User{}
	err := s.db.QueryRow(
		"SELECT id, username, password_hash, role, department FROM users WHERE username = ?",
		username,
	).Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Role, &user.Department)
	if err != nil {
		return nil, fmt.Errorf("user not found")
	}

	return nil, errors.New("invalid password")
}
```

**Vulnerable points:**

- **Line 52** — password comparison against hardcoded strings (`"password"`, `"password123"`).
- **Lines 64–74** — `password_hash` is loaded from the database but **never validated**. The flow simply returns `invalid password`.

---

## 4. How to Fix

### 4.1 Remove the hardcoded check

Remove the block that accepts `"password"` / `"password123"`.

### 4.2 Compare against a hash using bcrypt

Use `bcrypt.CompareHashAndPassword` (package `golang.org/x/crypto/bcrypt`) to
verify the provided password against the stored hash. The seed hashes in
`internal/database/database.go:100` must be generated with `bcrypt.GenerateFromPassword`.

```go
import "golang.org/x/crypto/bcrypt"

func (s *AuthService) Authenticate(username, password string) (*models.User, error) {
	if username == "" || password == "" {
		return nil, errors.New("username and password are required")
	}

	user := &models.User{}
	err := s.db.QueryRow(
		"SELECT id, username, password_hash, role, department FROM users WHERE username = ?",
		username,
	).Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Role, &user.Department)
	if err != nil {
		return nil, errors.New("user not found")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return nil, errors.New("invalid credentials")
	}

	return user, nil
}
```

### 4.3 Complementary measures

- **Strong password policy** at registration (minimum length, complexity).
- **Account lockout / rate limiting** after failed login attempts
  (brute-force protection).
- **Constant-time comparison** for credentials (see `internal/timing/timing.go`).
- Return generic error messages (`invalid credentials`) without revealing whether
  the user exists.

---

## 5. Summary / Checklist

- [ ] Remove hardcoded credentials and passwords from the code.
- [ ] Store passwords only as hashes (bcrypt/Argon2id).
- [ ] Verify the password with `bcrypt.CompareHashAndPassword`.
- [ ] Add account lockout and rate limiting.