// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"net"
	"net/http"
	"strings"
)

// CanonicalHostRedirect returns middleware that sends a 301 permanent redirect
// from the bare apex domain (e.g. beeswarmmap.org) to the configured canonical
// host (e.g. www.beeswarmmap.org), preserving path and query parameters.
func CanonicalHostRedirect(canonicalHost string, next http.Handler) http.Handler {
	canonical := strings.ToLower(strings.TrimSpace(canonicalHost))
	if canonical == "" || !strings.HasPrefix(canonical, "www.") {
		return next
	}
	apex := strings.TrimPrefix(canonical, "www.")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
			r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != apex {
			next.ServeHTTP(w, r)
			return
		}
		uri := r.URL.RequestURI()
		if !strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "//") {
			uri = "/"
		}
		target := "https://" + canonical + uri
		http.Redirect(w, r, target, http.StatusMovedPermanently) // #nosec G710 -- target host is fixed to server-configured CANONICAL_HOST; URI is forced single-leading-slash relative.
	})
}
