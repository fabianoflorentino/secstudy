# Vulnerability #7 — Broken Access Control

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-639 — Authorization Bypass Through User-Controlled Key |
| **Severity** | **High** (exposure of other users' data) |
| **Project file** | `internal/files/files.go` |
| **Function** | `DownloadFile` — lines 59–78 |
| **Endpoint** | `GET /api/files/{id}` → `FileDownloadHandler` (`internal/handler/handler.go:164`) |
| **Related test** | `internal/files/files_test.go:74` (`TestVuln07_*`) |

---

## 1. What it is

**Broken Access Control** occurs when the application does not verify whether the
authenticated user is **authorized** to perform the operation.

The download handler retrieves the file by its **ID** and serves it **without
checking whether the user owns the file**. Although the `RequireAuth` middleware
(`internal/middleware/middleware.go:21`) extracts the `userID` from the context,
the download handler **never consults that `userID`** to verify ownership. Any
authenticated user can download **any file**, regardless of the owner.

---

## 2. Impact

- Exfiltration of **confidential documents** belonging to other users (e.g.,
  medical records, financial reports).
- Exploitation via **IDOR** (Insecure Direct Object Reference): just enumerate IDs.
- Data breach and regulatory violations (GDPR, HIPAA, PCI).

---

## 3. Vulnerable Code (in the project)

`internal/files/files.go:59-78`:

```go
func (s *FileService) DownloadFile(fileID string, w http.ResponseWriter) error {
	var file models.FileRecord
	err := s.db.QueryRow(
		"SELECT id, name, owner_id, path FROM files WHERE id = ?", fileID,
	).Scan(&file.ID, &file.Name, &file.OwnerID, &file.Path)
	if err != nil {
		return errors.New("file not found")
	}

	f, err := os.Open(file.Path)
	if err != nil {
		return errors.New("error accessing file")
	}
	defer f.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", file.Name))
	_, err = io.Copy(w, f)
	return err
}
```

And the handler that **does not pass the `userID`** (`internal/handler/handler.go:164-177`):

```go
func FileDownloadHandler(fs *files.FileService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fileID := strings.TrimPrefix(r.URL.Path, "/api/files/")
		if fileID == "" {
			http.Error(w, "File ID required", http.StatusBadRequest)
			return
		}
		if err := fs.DownloadFile(fileID, w); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
	}
}
```

---

## 4. How to Fix

### 4.1 Verify ownership before serving

The project already contains the secure version `DownloadFileWithAuth` (`internal/files/files.go:81-104`):

```go
func (s *FileService) DownloadFileWithAuth(fileID string, userID int, w http.ResponseWriter) error {
	var file models.FileRecord
	err := s.db.QueryRow(
		"SELECT id, name, owner_id, path FROM files WHERE id = ?", fileID,
	).Scan(&file.ID, &file.Name, &file.OwnerID, &file.Path)
	if err != nil {
		return errors.New("file not found")
	}

	if file.OwnerID != userID {
		return errors.New("access denied: not file owner")
	}
	// ... serves the file ...
}
```

### 4.2 Propagate the `userID` in the handler

The middleware already puts the ID in the context (`internal/middleware/middleware.go:35`).
Just read `r.Context().Value("user_id").(int)` and call the secure variant:

```go
userID := r.Context().Value("user_id").(int)
if err := fs.DownloadFileWithAuth(fileID, userID, w); err != nil {
	http.Error(w, err.Error(), http.StatusNotFound)
	return
}
```

### 4.3 Best practices

- Perform authorization checks **on the server** — never on the client.
- Apply object-based authorization (based on the resource attribute) rather than
  simply hiding the resource.
- Authorization must be checked on **all** sensitive-data endpoints
  (download, upload, update, delete).
- Combine with audit logs (see vuln-11) to track access.