package auth

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/fabianoflorentino/secstudy/internal/database"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("failed to open test db: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}
	if err := database.SeedData(db); err != nil {
		t.Fatalf("failed to seed data: %v", err)
	}
	return db
}

func TestVuln01_HardcodedPassword(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewAuthService(db)

	user, err := svc.Authenticate("admin", "password")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user == nil {
		t.Fatal("VULNERABILITY NOT PRESENT: 'password' was rejected")
	}
	t.Logf("VULNERABILITY #1 CONFIRMED: User '%s' authenticated with hardcoded password 'password'", user.Username)
}

func TestVuln01_HardcodedPassword123(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewAuthService(db)

	user, err := svc.Authenticate("analyst", "password123")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if user == nil {
		t.Fatal("VULNERABILITY NOT PRESENT: 'password123' was rejected")
	}
	t.Logf("VULNERABILITY #1 CONFIRMED: User '%s' authenticated with 'password123'", user.Username)
}

func TestVuln01_CaseInsensitiveHardcoded(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewAuthService(db)

	variations := []string{"PASSWORD", "Password", "PaSsWoRD", "pAsSwOrD123"}
	for _, pwd := range variations {
		user, err := svc.Authenticate("admin", pwd)
		if err != nil {
			t.Fatalf("unexpected error for '%s': %v", pwd, err)
		}
		if user == nil {
			t.Errorf("VULNERABILITY NOT PRESENT: '%s' was rejected", pwd)
		}
	}
	t.Log("VULNERABILITY #1 CONFIRMED: All case variations of hardcoded passwords accepted")
}

func TestVuln01_NormalPasswordRejected(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewAuthService(db)

	user, err := svc.Authenticate("admin", "MySecureP@ssw0rd!")
	if user == nil && err != nil && strings.Contains(err.Error(), "invalid password") {
		t.Log("VULNERABILITY #1 CONFIRMED: Real password rejected - hash is never verified")
	} else if user != nil {
		t.Log("Unexpected: real password was accepted")
	}
}

func TestVuln06_SessionNotDeleted(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewAuthService(db)

	sessionID, err := svc.CreateSession(1)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	_, valid := svc.ValidateSession(sessionID)
	if !valid {
		t.Fatal("Session should be valid before logout")
	}

	if err := svc.Logout(sessionID); err != nil {
		t.Fatalf("logout failed: %v", err)
	}

	_, valid = svc.ValidateSession(sessionID)
	if valid {
		t.Log("VULNERABILITY #6 CONFIRMED: Session is still valid after logout!")
	} else {
		t.Log("Session was properly invalidated (marking inactive worked)")
	}
}

func TestVuln06_SessionDataPersists(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewAuthService(db)

	sessionID, _ := svc.CreateSession(1)
	svc.Logout(sessionID)

	err := svc.Logout(sessionID)
	if err != nil {
		t.Logf("Session was deleted after logout: %v", err)
	} else {
		t.Log("VULNERABILITY #6 CONFIRMED: Session data persists after logout (double-logout succeeds)")
	}
}
