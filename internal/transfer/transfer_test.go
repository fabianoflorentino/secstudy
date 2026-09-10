package transfer

import (
	"database/sql"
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

func TestVuln03_CSRF_NoTokenValidation(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	ts := NewTransferService(db)

	receipt, err := ts.ProcessTransfer(1, "wallet_analyst", 100)
	if err != nil {
		t.Fatalf("transfer failed: %v", err)
	}

	if receipt == "" {
		t.Fatal("Expected a receipt")
	}

	t.Logf("VULNERABILITY #3 CONFIRMED: Transfer succeeded without CSRF token. Receipt: %s", receipt)
}

func TestVuln03_CSRF_NoOriginCheck(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	ts := NewTransferService(db)

	receipt, err := ts.ProcessTransfer(1, "wallet_analyst", 50)
	if err != nil {
		t.Fatalf("transfer failed: %v", err)
	}

	t.Logf("VULNERABILITY #3 CONFIRMED: Transfer accepted from any origin. Receipt: %s", receipt)
}
