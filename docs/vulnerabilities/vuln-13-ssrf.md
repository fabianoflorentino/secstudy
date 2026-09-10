# Vulnerability #13 — Server-Side Request Forgery (SSRF)

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-918 — Server-Side Request Forgery |
| **Severity** | **High** (access to internal services and cloud metadata) |
| **Project file** | `internal/fetch/fetch.go` |
| **Function** | `FetchURL` — lines 29–42 |
| **Endpoint** | `GET /api/fetch?url=` → `FetchHandler` (`internal/handler/handler.go:259`) |
| **Related test** | `internal/fetch/fetch_test.go:10` (`TestVuln13_SSRF_*`) |

---

## 1. What it is

**SSRF** lets an attacker make the **server** perform HTTP requests to
destinations of their choice. If a user-provided URL is fetched without
validation, the server can be used as a proxy to reach:

- **Internal addresses** (`169.254.169.254`, `127.0.0.1`, `10.x.x.x`).
- **Internal network services** (databases, administration APIs).
- **Cloud provider metadata** (AWS/GCP/Azure instance metadata — where
  temporary credentials are stored).

The `FetchURL` function does `client.Get(rawURL)` **without validating the URL
host**.

---

## 2. Impact

- **Reading cloud metadata** → theft of temporary credentials to escalate
  privileges.
- Enumeration/exploitation of **internal services** that should not be public.
- Use of the server as a **proxy** for attacks (including internal port scanning).

---

## 3. Vulnerable Code (in the project)

`internal/fetch/fetch.go:29-42`:

```go
func (f *FetcherService) FetchURL(rawURL string) (string, error) {
	resp, err := f.client.Get(rawURL)
	if err != nil {
		return "", fmt.Errorf("failed to fetch URL: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response: %w", err)
	}

	return string(body), nil
}
```

---

## 4. How to Fix

### 4.1 Validate the host against an allowlist

The project already contains the secure version `FetchURLSafe` (`internal/fetch/fetch.go:44-70`):

```go
func (f *FetcherService) FetchURLSafe(rawURL string, allowedHosts []string) (string, error) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}

	if !isAllowedHost(parsedURL.Host, allowedHosts) {
		return "", errors.New("host not allowed")
	}

	if isPrivateIP(parsedURL.Hostname()) {
		return "", errors.New("private IPs are not allowed")
	}

	resp, err := f.client.Get(rawURL)
	if err != nil {
		return "", fmt.Errorf("failed to fetch URL: %w", err)
	}
	defer resp.Body.Close()
	// ...
}
```

**Checks applied:**

- **Host allowlist** (`isAllowedHost`, `internal/fetch/fetch.go:72-79`).
- **Private / loopback / link-local IP blocking** (`isPrivateIP`,
  `internal/fetch/fetch.go:81-94`).

### 4.2 From defense to practice

- **Sanitize and re-validate** after parsing: IPv6, DNS rebinding
  (resolve, then validate all resolved IPs), URLs with credentials, and
  redirects (`CheckRedirect` limited).
- **Restrict protocol**: only `http/https` (`parsedURL.Scheme`).
- Block destinations by **well-known/internal DNS** instead of relying only on
  prefix matching.
- In the handler, pass the allowed-host list configured by environment.

### 4.3 Remove the endpoint if not necessary

If the fetch feature is not essential, **remove the endpoint** — this is the
most effective mitigation.

---

## 5. Summary / Checklist

- [ ] Parse and validate the URL (http/https scheme).
- [ ] Apply a **host allowlist**.
- [ ] Block **private/loopback/link-local IPs** and DNS rebinding.
- [ ] Limit redirects and credentials in the URL.
- [ ] Use `FetchURLSafe` instead of `FetchURL` in `FetchHandler`.