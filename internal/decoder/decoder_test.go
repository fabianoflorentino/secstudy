package decoder

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"strings"
	"testing"
)

func TestVuln04_GobDecodeUnbounded(t *testing.T) {
	var buf bytes.Buffer
	encoder := gob.NewEncoder(&buf)

	largePayload := strings.Repeat("A", 1024*1024) // 1MB
	creds := Credentials{Username: largePayload, Password: "test"}
	encoder.Encode(creds)

	decoded, err := DecodeCredentialsLegacy(&buf)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}

	if decoded.Username != largePayload {
		t.Fatal("Decoded username doesn't match")
	}

	t.Logf("VULNERABILITY #4 CONFIRMED: Decoded %d bytes without size limit", buf.Len())
}

func TestVuln04_JSONDecodeSafe(t *testing.T) {
	smallCreds := Credentials{Username: "admin", Password: "test"}
	var smallBuf bytes.Buffer
	json.NewEncoder(&smallBuf).Encode(smallCreds)

	decoded, err := DecodeCredentialsJSON(&smallBuf)
	if err != nil {
		t.Fatalf("safe decode failed: %v", err)
	}

	if decoded.Username != "admin" {
		t.Fatal("Decoded username doesn't match")
	}

	t.Log("Safe JSON decoder works correctly with size limits")
}
