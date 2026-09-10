# Vulnerability #5 — Path Traversal

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-22 — Improper Limitation of a Pathname to a Restricted Directory |
| **Severity** | **High** (reading/writing/removing files outside the allowed directory) |
| **Project file** | `internal/files/files.go` |
| **Functions** | `UploadFile` — lines 36–54; `DeleteFile` — lines 109–121 |
| **Endpoint** | `POST /api/files/upload?dir=&file=` → `FileUploadHandler` (`internal/handler/handler.go:143`) |
| **Related test** | `internal/files/files_test.go:31` (`TestVuln05_PathTraversal_*`) |

---

## 1. What it is

**Path Traversal** lets an attacker manipulate path parameters (for example
`../../etc/passwd`) to access, modify, or delete files in **directories outside**
the intended scope.

In the project, `UploadFile` and `DeleteFile` build the path through **string
concatenation** (`webRoot + "/" + directory + "/" + filename`) instead of using
robust validation based on `filepath.Clean` + prefix check. `filepath.Clean` is
even called, but **the result is not validated against the root directory**, and
the `..` check is insufficient (it can be bypassed with encoding or variations).

---

## 2. Impact

- **Upload/writing of files** to any location in the file system
  (e.g., overwriting system files, planting webshells).
- **Download/reading** of sensitive files outside `webRoot`.
- **Arbitrary file deletion** (`DeleteFile`) on the server.

---

## 3. Vulnerable Code (in the project)

### `UploadFile` — `internal/files/files.go:36-54`

```go
func (s *FileService) UploadFile(ownerID int, directory, filename, content string) error {
	filePath := s.webRoot + "/" + directory + "/" + filename   // ← string concatenation
	cleanPath := filepath.Clean(filePath)

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	if err := os.WriteFile(cleanPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}
	// ...
}
```

### `DeleteFile` — `internal/files/files.go:109-121`

```go
func (s *FileService) DeleteFile(directory, filename string) error {
	filePath := s.webRoot + "/" + directory + "/" + filename
	cleanPath := filepath.Clean(filePath)

	if strings.Contains(directory, "..") || strings.Contains(filename, "..") {
		return errors.New("invalid path: directory traversal detected")
	}
	// ...
	if err := os.Remove(cleanPath); err != nil {
		return fmt.Errorf("failed to delete file: %w", err)
	}
	return nil
}
```

**Why it fails:** `filepath.Clean` removes the `..`, but does not prevent the
result from **escaping** out of `webRoot`. The `strings.Contains(..., "..")`
check is bypassable (e.g., URL-encoded paths, `/etc/..//etc/passwd`, alternate
separators).

---

## 4. How to Fix

### 4.1 Validate the cleaned path inside the root directory

Rule: **always** normalize the path and ensure `webRoot` is the real prefix of
the final result — never accept the raw path.

```go
func resolveSafePath(webRoot, directory, filename string) (string, error) {
	dir := filepath.Clean(directory)
	fn := filepath.Base(filename) // discards sub-directories and ".." from the name
	base := filepath.Clean(webRoot)
	target := filepath.Join(base, dir, fn)

	rel, err := filepath.Rel(base, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", errors.New("invalid path: traversal detected")
	}
	return target, nil
}
```

> **Tip (Go 1.24+):** prefer **`os.Root`** — it creates a "root" that natively
> rejects any access outside the directory:
> `root, _ := os.OpenRoot(webRoot); root.Open(fileName)`.

### 4.2 Apply the protection to every file operation

`UploadFile` and `DeleteFile` must use `resolveSafePath` before any
`os.MkdirAll`, `os.WriteFile`, `os.Remove`, or `os.Open`. Also reject empty
names, `.`, `..`, and slashes in the `filename`.

### 4.3 Avoid unnecessary exposure

- Do not let the user provide the **directory** freely; derive it from a
  controlled structure (e.g., `webRoot/<userID>/`).
- Use lists of allowed extensions depending on the use case.