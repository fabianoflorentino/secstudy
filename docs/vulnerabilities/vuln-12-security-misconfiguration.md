# Vulnerability #12 — Security Misconfiguration (Database)

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-16 / CWE-522 (Credentials) / CWE-319 (Cleartext) |
| **Severity** | **High** (credential and in-transit data exposure) |
| **Project file** | `internal/database/database.go` |
| **Functions** | `DBConfig` — lines 15–24; `DefaultConfig` — lines 26–37 |
| **Runtime usage** | `cmd/secstudy/main.go:53-55` (connection/config string logging) |
| **Related test** | `internal/database/database_test.go:23` (`TestVuln12_HardcodedDBCredentials`) |

---

## 1. What it is

**Security Misconfiguration** happens when sensitive settings are defined
insecurely, opening an unnecessary attack surface. In this project, the database
configuration contains:

1. **`SSLMode: "disable"`** — connection **without encryption** (in-transit data
   can be sniffed).
2. **Plain-text password** in the `DBConfig` struct and **hardcoded** in the code
   (`"super_secret_password_123"`).
3. **Hardcoded username** (`"admin"`).
4. If the connection string were built with `fmt.Sprintf`, the credentials would
   be exposed in possible logs.

---

## 2. Impact

- Exposure of database credentials in **source code, logs, Git history, and
  backups**.
- In-transit data with TLS disabled (man-in-the-middle, packet sniffing).
- Easier lateral access and data exfiltration.
- Without **credential rotation** and secure **connection pooling**, the risk is
  amplified.

---

## 3. Vulnerable Code (in the project)

`internal/database/database.go:15-37`:

```go
type DBConfig struct {
	Host         string
	Port         int
	User         string
	Password     string // BUG: plain text password in config
	DBName       string
	MaxOpenConns int
	MaxIdleConns int
	SSLMode      string // BUG: "disable" means no encryption
}

func DefaultConfig() DBConfig {
	return DBConfig{
		Host:         "localhost",
		Port:         5432,
		User:         "admin",
		Password:     "super_secret_password_123", // BUG: hardcoded credential
		DBName:       "security_vulns",
		MaxOpenConns: 25,
		MaxIdleConns: 5,
		SSLMode:      "disable", // BUG: no TLS for database connection
	}
}
```

---

## 4. How to Fix

### 4.1 Remove credentials from the code (secrets)

Read credentials from **environment variables** or a **secrets manager**
(AWS Secrets Manager, Vault, Docker secrets):

```go
func ConfigFromEnv() DBConfig {
	return DBConfig{
		Host:         os.Getenv("DB_HOST"),
		Port:         mustPort(os.Getenv("DB_PORT")),
		User:         os.Getenv("DB_USER"),
		Password:     os.Getenv("DB_PASSWORD"), // ← never hardcoded
		DBName:       os.Getenv("DB_NAME"),
		MaxOpenConns: 25,
		MaxIdleConns: 5,
		SSLMode:      "require", // ← TLS required
	}
}
```

### 4.2 Enable TLS on the connection

Configure `SSLMode: "require"` (or `"verify-full"` with CA), at minimum, for
production:

- **PostgreSQL:** `sslmode=require` / `verify-full`.
- **MySQL:** `tls=true` / preferQueryProtocol.
- Never `disable` for sensitive data.

### 4.3 Never log the connection string

In `cmd/secstudy/main.go:53-55` the configuration is logged. Fix it to **not
print** credentials:

```go
log.Printf("[CONFIG] Connecting to %s:%d as %s (SSL: %s)",
	config.Host, config.Port, config.User, config.SSLMode) // ← do not include password
```

### 4.4 Additional best practices

- **Credential rotation** periodic and per environment.
- **Connection pooling** configured (`SetMaxOpenConns`, `SetMaxIdleConns`,
  `SetConnMaxLifetime`).
- Database user with **least privilege** (no `DROP`/`DDL` in production).
- Add `.env`, secrets, and config files to `.gitignore`.