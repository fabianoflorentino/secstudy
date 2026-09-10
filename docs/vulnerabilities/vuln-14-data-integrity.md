# Vulnerability #14 — Software and Data Integrity Failures

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-353 — Failure to Verify Integrity / CWE-494 — Download of Code Without Integrity Check |
| **Severity** | **High–Critical** (malicious code execution in the payment processor) |
| **Project file** | `internal/handler/handler.go` |
| **Function** | `PluginLoadHandler` — lines 318–340 |
| **Endpoint** | `POST /api/plugin` → `PluginLoadHandler` |
| **Related test** | documented in the README as `TestVuln14_*` |

---

## 1. What it is

**Software/data integrity failures** occur when code or files are
loaded/downloaded **without integrity verification**, letting a tampered or
malicious component be executed.

The scenario is the loading of **plugins** (`.so`) in the payment processor:

```go
func (pp *PaymentProcessor) LoadFraudPlugin(pluginPath string) error {
	if !strings.HasSuffix(pluginPath, ".so") {   // only check
		return fmt.Errorf("invalid plugin format")
	}
	plug, err := plugin.Open(pluginPath)          // ← loads and executes the code
	// ...
}
```

The plugin is loaded from a **user-provided path** without:

1. **Digital signature verification** of the plugin.
2. **Hash/checksum verification** of the file.
3. **Path validation** against allowed directories.
4. **Sandboxing** of the loaded plugin.

In the current project, `PluginLoadHandler` (`internal/handler/handler.go:318-340`)
reproduces exactly the same **weak** pattern: validates only the `.so` suffix.

---

## 2. Impact

- **Arbitrary code execution** in the application process (a `.so` plugin with
  a malicious payload).
- Compromise of the **integrity of financial transactions** and data.
- Supply-chain compromise: a swapped/tampered plugin runs with the application's
  privileges.

---

## 3. Vulnerable Code (in the project)

`internal/handler/handler.go:318-340`:

```go
func PluginLoadHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			PluginPath string `json:"plugin_path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}

		if !strings.HasSuffix(req.PluginPath, ".so") {
			http.Error(w, "Invalid plugin format", http.StatusBadRequest)
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"status": "plugin loaded"})
	}
}
```

**Problem:** the only check is `strings.HasSuffix(req.PluginPath, ".so")`.
There is no signature, hash, directory allowlist, or sandbox.

---

## 4. How to Fix

### 4.1 Verify integrity before loading

- **Digital signature** — validate against a trusted certificate/`public key`.
- **Hash/checksum** — compare the file's SHA-256 against a signed value:

```go
func verifyPlugin(path string, expectedHash string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if !timing.CompareToken(strings.ToLower(hash), strings.ToLower(expectedHash)) {
		return errors.New("plugin integrity check failed")
	}
	return nil
}
```

### 4.2 Restrict the path (directory allowlist)

Accept only paths inside a controlled directory (without unsafe concatenation
and with path traversal validation — see vuln-05):

```go
const pluginsDir = "/opt/app/plugins"

func validPluginPath(p string) bool {
	clean := filepath.Clean(p)
	rel, err := filepath.Rel(pluginsDir, clean)
	return err == nil && !strings.HasPrefix(rel, "..")
}
```

### 4.3 Sandbox and least privilege

- Load plugins in an **isolated process/sandbox** with resource limits.
- Do not allow a **client-provided path** — the plugin must be selected by
  reference (ID) from a pre-validated repository.
- Record audit logs of the loading (see vuln-11).

### 4.4 Preference: eliminate externally-provided plugins

If plugins are not essential, **remove the `/api/plugin` endpoint**. For secure
extensibility, use **whitelisted features** (feature flags) instead of loading
arbitrary code.

---

## 5. Summary / Checklist

- [ ] Verify **digital signature** and **hash** before loading plugins.
- [ ] Restrict paths to an allowed directory (allowlist + anti-traversal).
- [ ] Never accept a client-provided plugin path.
- [ ] Execution sandbox and audit logs.
- [ ] Remove the endpoint if the feature is not essential.