package database

import (
	"database/sql"
	"testing"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("failed to open test db: %v", err)
	}
	if err := RunMigrations(db); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}
	if err := SeedData(db); err != nil {
		t.Fatalf("failed to seed data: %v", err)
	}
	return db
}

func TestVuln12_HardcodedDBCredentials(t *testing.T) {
	config := DefaultConfig()

	if config.Password == "" {
		t.Fatal("Expected hardcoded password in config")
	}

	if config.Password == "super_secret_password_123" {
		t.Logf("VULNERABILITY #12 CONFIRMED: Hardcoded password found: '%s'", config.Password)
	}

	if config.SSLMode == "disable" {
		t.Logf("VULNERABILITY #12 CONFIRMED: SSL disabled for database connection (SSLMode: %s)", config.SSLMode)
	}

	if config.User == "admin" {
		t.Logf("VULNERABILITY #12 CONFIRMED: Hardcoded username: '%s'", config.User)
	}
}
