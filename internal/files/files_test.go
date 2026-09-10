package files

import (
	"database/sql"
	"os"
	"path/filepath"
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

func TestVuln05_PathTraversal_Upload(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	tmpDir := t.TempDir()
	fs := NewFileService(db, tmpDir)

	err := fs.UploadFile(1, "documents", "../../etc/attacker_file", "malicious content")
	if err != nil {
		t.Logf("Path traversal prevented: %v", err)
		return
	}

	attackerFile := "/etc/attacker_file"
	if _, statErr := os.Stat(attackerFile); statErr == nil {
		t.Log("VULNERABILITY #5 CONFIRMED: File written to /etc/ via path traversal")
		os.Remove(attackerFile)
	} else {
		t.Logf("VULNERABILITY #5: Upload succeeded without proper path validation. Path used: %s",
			filepath.Clean(tmpDir+"/documents/../../etc/attacker_file"))
	}
}

func TestVuln05_PathTraversal_Delete(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	tmpDir := t.TempDir()
	fs := NewFileService(db, tmpDir)

	legitFile := tmpDir + "/docs/legit.txt"
	os.MkdirAll(tmpDir+"/docs", 0755)
	os.WriteFile(legitFile, []byte("legitimate"), 0644)

	err := fs.DeleteFile("docs/../../etc", "passwd")

	if err != nil {
		t.Logf("Path traversal detected in delete: %v", err)
	} else {
		t.Log("VULNERABILITY #5 CONFIRMED: Delete succeeded with path traversal attempt")
	}
}
