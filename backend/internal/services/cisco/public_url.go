package cisco

import (
	"net/http"
	"os"
	"strings"
)

func PublicAPIBaseURL(req *http.Request) string {
	if configured := strings.TrimSpace(
		os.Getenv("PUBLIC_API_BASE_URL"),
	); configured != "" {
		return configured
	}

	scheme := strings.TrimSpace(
		req.Header.Get("X-Forwarded-Proto"),
	)

	if scheme == "" {
		if req.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}

	// The reverse proxy must preserve the public Host and overwrite
	// X-Forwarded-Proto. Do not trust an arbitrary X-Forwarded-Host.
	return scheme + "://" + req.Host
}
