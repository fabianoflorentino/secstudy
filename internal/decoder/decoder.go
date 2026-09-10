// VULNERABILITY #4 - Deserialization of Untrusted Data (CWE-502):
// The legacy gob decoder reads data without size limits or schema
// validation. An attacker can send oversized payloads to cause
// memory exhaustion (DoS) or exploit decoder vulnerabilities.
package decoder

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"io"
)

const MaxPayloadBytes = 4 * 1024 // 4KB

type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func DecodeCredentialsJSON(r io.Reader) (Credentials, error) {
	var creds Credentials
	limited := io.LimitReader(r, MaxPayloadBytes)
	dec := json.NewDecoder(limited)
	dec.DisallowUnknownFields()

	if err := dec.Decode(&creds); err != nil {
		return creds, err
	}

	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return creds, errors.New("trailing data")
	}

	return creds, nil
}

// DecodeCredentialsLegacy decodes credentials using the gob protocol.
//
// VULNERABILITY #4: This function has NO size limits and NO schema
// validation. The gob decoder will happily read unlimited data and
// accept any field names.
func DecodeCredentialsLegacy(r io.Reader) (Credentials, error) {
	var creds Credentials
	decoder := gob.NewDecoder(r)
	if err := decoder.Decode(&creds); err != nil {
		return creds, err
	}
	return creds, nil
}

func DecodeCredentialsLegacyBuggy(data []byte) (Credentials, error) {
	var creds Credentials
	decoder := gob.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&creds); err != nil {
		return creds, err
	}
	return creds, nil
}
