package fetch

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVuln13_SSRF_Localhost(t *testing.T) {
	svc := NewFetcherService()

	internalServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("SECRET_INTERNAL_DATA"))
	}))
	defer internalServer.Close()

	content, err := svc.FetchURL(internalServer.URL)
	if err != nil {
		t.Fatalf("fetch failed: %v", err)
	}

	if strings.Contains(content, "SECRET_INTERNAL_DATA") {
		t.Logf("VULNERABILITY #13 CONFIRMED: SSRF to internal service succeeded. Got: %s", content)
	}
}

func TestVuln13_SSRF_PrivateIP(t *testing.T) {
	svc := NewFetcherService()

	_, err := svc.FetchURL("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Logf("Request to private IP failed (expected in test env): %v", err)
		t.Log("VULNERABILITY #13: Fetcher does not block private IPs")
	}

	_, err = svc.FetchURLSafe("http://169.254.169.254/latest/meta-data/", []string{"example.com"})
	if err != nil && strings.Contains(err.Error(), "not allowed") {
		t.Log("Safe fetcher properly blocks private IPs")
	}
}
