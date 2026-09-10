// VULNERABILITY #5 - Path Traversal (CWE-22):
// The upload function uses string concatenation to build file paths
// instead of filepath.Join + filepath.Clean + prefix validation.
package files

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fabianoflorentino/secstudy/internal/models"
)

type FileService struct {
	db      *sql.DB
	webRoot string
}

func NewFileService(db *sql.DB, webRoot string) *FileService {
	return &FileService{db: db, webRoot: webRoot}
}

// UploadFile stores a file on disk and records it in the database.
//
// VULNERABILITY #5: The path is built using string concatenation
// and the filename is not sanitized for directory traversal sequences.
func (s *FileService) UploadFile(ownerID int, directory, filename, content string) error {
	filePath := s.webRoot + "/" + directory + "/" + filename
	cleanPath := filepath.Clean(filePath)

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	if err := os.WriteFile(cleanPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}

	_, err := s.db.Exec(
		"INSERT INTO files (name, owner_id, path, size) VALUES (?, ?, ?, ?)",
		filename, ownerID, cleanPath, len(content),
	)
	return err
}

// DeleteFile removes a file.
//
// VULNERABILITY #5: Same path traversal issue as UploadFile.
func (s *FileService) DeleteFile(directory, filename string) error {
	filePath := s.webRoot + "/" + directory + "/" + filename
	cleanPath := filepath.Clean(filePath)

	if strings.Contains(directory, "..") || strings.Contains(filename, "..") {
		return errors.New("invalid path: directory traversal detected")
	}

	if err := os.Remove(cleanPath); err != nil {
		return fmt.Errorf("failed to delete file: %w", err)
	}
	return nil
}

func (s *FileService) GetUserFiles(userID int) ([]models.FileRecord, error) {
	rows, err := s.db.Query("SELECT id, name, owner_id, path, size FROM files WHERE owner_id = ?", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var fileRecords []models.FileRecord
	for rows.Next() {
		var f models.FileRecord
		if err := rows.Scan(&f.ID, &f.Name, &f.OwnerID, &f.Path, &f.Size); err != nil {
			return nil, err
		}
		fileRecords = append(fileRecords, f)
	}
	return fileRecords, nil
}
