// VULNERABILITY #13 - Server-Side Request Forgery (SSRF) (CWE-918):
// The FetchURL function fetches a user-provided URL without validating
// the target host.
package fetch

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type FetcherService struct {
	client *http.Client
}

func NewFetcherService() *FetcherService {
	return &FetcherService{
		client: &http.Client{Timeout: 10 * time.Second},
	}
}

// FetchURL retrieves content from a user-provided URL.
//
// VULNERABILITY #13: No validation of the target URL's host.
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

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response: %w", err)
	}

	return string(body), nil
}

func isAllowedHost(host string, allowed []string) bool {
	for _, h := range allowed {
		if host == h {
			return true
		}
	}
	return false
}

func isPrivateIP(hostname string) bool {
	privatePrefixes := []string{
		"127.", "10.", "172.16.", "172.17.", "172.18.", "172.19.",
		"172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
		"172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
		"192.168.", "169.254.",
	}
	for _, prefix := range privatePrefixes {
		if strings.HasPrefix(hostname, prefix) {
			return true
		}
	}
	return hostname == "localhost" || hostname == "0.0.0.0"
}
