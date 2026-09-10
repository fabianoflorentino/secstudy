package admin

import (
	"bytes"
	"database/sql"
	"log"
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

func TestVuln11_NoAuditLogForDelete(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "[TEST] ", log.LstdFlags)

	svc := NewAdminService(db, logger)

	err := svc.DeleteResource(1, "1")
	if err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	logOutput := logBuf.String()
	if logOutput == "" || !strings.Contains(logOutput, "AUDIT") {
		t.Log("VULNERABILITY #11 CONFIRMED: Delete operation executed without audit log")
		t.Logf("Log output: %q", logOutput)
	} else {
		t.Log("Audit log found (unexpected for vulnerable implementation)")
	}
}

func TestVuln11_NoAuditLogForElevation(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "[TEST] ", log.LstdFlags)

	svc := NewAdminService(db, logger)

	err := svc.ElevateUserRole(1, 3, "admin")
	if err != nil {
		t.Fatalf("elevation failed: %v", err)
	}

	logOutput := logBuf.String()
	if !strings.Contains(logOutput, "AUDIT") {
		t.Log("VULNERABILITY #11 CONFIRMED: Role elevation logged minimally, no audit trail")
		t.Logf("Log output: %q", logOutput)
	}
}
