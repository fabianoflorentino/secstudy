# Vulnerability #4 — Deserialization of Untrusted Data

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-502 — Deserialization of Untrusted Data |
| **Severity** | **High** (DoS via memory exhaustion, decoder exploits) |
| **Project file** | `internal/decoder/decoder.go` |
| **Function** | `DecodeCredentialsLegacy` — lines 44–51 |
| **Endpoint** | `POST /api/decode` → `DecodeHandler` (`internal/handler/handler.go:300`) |
| **Related test** | `internal/decoder/decoder_test.go:11` (`TestVuln04_GobDecodeUnbounded`) |

---

## 1. What it is

**Deserialization of untrusted data** occurs when the application converts data
coming from the client (or an external source) into objects **without size
limits and without schema validation**.

The legacy function uses the Go **gob** protocol:

```go
func decodeCredentialsLegacy(r io.Reader) (Credentials, error) {
	var creds Credentials
	decoder := gob.NewDecoder(r)
	if err := decoder.Decode(&creds); err != nil {
		return creds, err
	}
	return creds, nil
}
```

Unlike the JSON version (`DecodeCredentialsJSON`, the secure variant), the gob
decoder **does not apply `io.LimitReader`** and **does not use
`DisallowUnknownFields()`**.

---

## 2. Impact

- **Arbitrary-size input** → possible **memory exhaustion / DoS**.
- **Unexpected fields** accepted in the payload (no schema validation).
- **Malicious data** that exploits known vulnerabilities of the gob decoder.

---

## 3. Vulnerable Code (in the project)

`internal/decoder/decoder.go:44-51`:

```go
func DecodeCredentialsLegacy(r io.Reader) (Credentials, error) {
	var creds Credentials
	decoder := gob.NewDecoder(r)
	if err := decoder.Decode(&creds); err != nil {
		return creds, err
	}
	return creds, nil
}
```

Compare with the **secure** version already in the project — `DecodeCredentialsJSON` (`internal/decoder/decoder.go:22-37`):

```go
func DecodeCredentialsJSON(r io.Reader) (Credentials, error) {
	var creds Credentials
	limited := io.LimitReader(r, MaxPayloadBytes) // ← size limit
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()                    // ← rejects unknown fields

	if err := dec.Decode(&creds); err != nil {
		return creds, err
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return creds, errors.New("trailing data")
	}

	return creds, nil
}
```

There is also a buggy variant `DecodeCredentialsLegacyBuggy` (`internal/decoder/decoder.go:53-60`).

---

## 4. How to Fix

### 4.1 Apply size limits

Every deserializer that receives untrusted input **must** impose a byte cap with
`io.LimitReader`:

```go
const MaxPayloadBytes = 4 * 1024 // 4KB

func DecodeCredentialsLegacySafe(r io.Reader) (Credentials, error) {
	var creds Credentials
	limited := io.LimitReader(r, MaxPayloadBytes)
	decoder := gob.NewDecoder(limited)
	if err := decoder.Decode(&creds); err != nil {
		return creds, err
	}
	// guarantees there is no leftover data beyond the limit
	if extra, _ := readAhead(limited); len(extra) > 0 {
		return creds, errors.New("payload exceeds limit")
	}
	return creds, nil
}
```

### 4.2 Prefer strict formats

- **Prefer strict JSON** over gob for external input, with limits and
  `DisallowUnknownFields()` (as already done in `DecodeCredentialsJSON`).
- **Avoid `encoding/gob`, `encoding/binary`, and `reflect`** over untrusted
  data, since they are harder to restrict securely.

### 4.3 Validate the schema after deserialization

```go
if creds.Username == "" || creds.Password == "" {
	return creds, errors.New("invalid credentials schema")
}
```

---

## 5. Summary / Checklist

- [ ] Apply `io.LimitReader` to every deserializer.
- [ ] Reject unknown fields (`DisallowUnknownFields`).
- [ ] Validate required fields after decoding.
- [ ] Prefer strict formats (JSON) over gob/binary for external input.