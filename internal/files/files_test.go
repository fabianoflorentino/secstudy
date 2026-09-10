package files

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

func TestVuln07_DownloadWithoutOwnership(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	tmpDir := t.TempDir()
	fs := NewFileService(db, tmpDir)

	err := fs.UploadFile(1, "secret", "report.pdf", "confidential data")
	if err != nil {
		t.Fatalf("upload failed: %v", err)
	}

	var fileID int
	db.QueryRow("SELECT id FROM files WHERE path LIKE ?", "%.TempDir%"+"secret/report.pdf").Scan(&fileID)
	if fileID == 0 {
		db.QueryRow("SELECT MAX(id) FROM files").Scan(&fileID)
	}

	w := httptest.NewRecorder()
	err = fs.DownloadFile(fmt.Sprintf("%d", fileID), w)

	if err != nil {
		t.Fatalf("download failed: %v", err)
	}

	if w.Code == http.StatusOK {
		t.Logf("VULNERABILITY #7 CONFIRMED: File downloaded without ownership check. Status: %d", w.Code)
	} else {
		t.Logf("Download returned status: %d", w.Code)
	}
}

func TestVuln07_SecureDownloadFailsForOtherUser(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	tmpDir := t.TempDir()
	fs := NewFileService(db, tmpDir)

	err := fs.UploadFile(1, "secret", "report.pdf", "confidential data")
	if err != nil {
		t.Fatalf("upload failed: %v", err)
	}

	var fileID int
	db.QueryRow("SELECT id FROM files WHERE path LIKE ?", "%secret/report.pdf").Scan(&fileID)
	if fileID == 0 {
		db.QueryRow("SELECT MAX(id) FROM files").Scan(&fileID)
	}

	w := httptest.NewRecorder()
	err = fs.DownloadFileWithAuth(fmt.Sprintf("%d", fileID), 2, w)

	if err != nil && strings.Contains(err.Error(), "access denied") {
		t.Log("Secure download properly rejected unauthorized access")
	} else if err != nil {
		t.Logf("Download error: %v", err)
	} else {
		t.Log("BUG: Secure download should have rejected user 2")
	}
}
