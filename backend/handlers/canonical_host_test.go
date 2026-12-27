// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCanonicalHostRedirect(t *testing.T) {
	t.Parallel()

	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := CanonicalHostRedirect("www.beeswarmmap.org", ok)

	// Apex GET redirects 301 to canonical www host preserving path and query.
	req := httptest.NewRequest(http.MethodGet, "https://beeswarmmap.org/map?org=demo", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMovedPermanently {
		t.Fatalf("expected 301, got %d", rr.Code)
	}
	if got := rr.Header().Get("Location"); got != "https://www.beeswarmmap.org/map?org=demo" {
		t.Fatalf("unexpected Location header: %q", got)
	}

	// Apex with explicit port also redirects.
	reqPort := httptest.NewRequest(http.MethodHead, "https://beeswarmmap.org:443/about", nil)
	rrPort := httptest.NewRecorder()
	h.ServeHTTP(rrPort, reqPort)
	if rrPort.Code != http.StatusMovedPermanently || rrPort.Header().Get("Location") != "https://www.beeswarmmap.org/about" {
		t.Fatalf("unexpected port redirect: %d -> %q", rrPort.Code, rrPort.Header().Get("Location"))
	}

	// Canonical host, health probes, staging/regional hosts, and POST pass through.
	for _, tc := range []struct {
		method string
		url    string
	}{
		{http.MethodGet, "https://www.beeswarmmap.org/"},
		{http.MethodGet, "https://beeswarmmap.org/readyz"},
		{http.MethodGet, "https://beeswarmmap.org/healthz"},
		{http.MethodGet, "https://staging.beeswarmmap.org/"},
		{http.MethodGet, "https://ca.beeswarmmap.org/"},
		{http.MethodPost, "https://beeswarmmap.org/api/organizations/apply"},
	} {
		rrCase := httptest.NewRecorder()
		h.ServeHTTP(rrCase, httptest.NewRequest(tc.method, tc.url, nil))
		if rrCase.Code != http.StatusOK {
			t.Errorf("%s %s: expected 200 pass-through, got %d", tc.method, tc.url, rrCase.Code)
		}
	}

	// Disabled when env var is empty.
	disabled := CanonicalHostRedirect("", ok)
	rrDis := httptest.NewRecorder()
	disabled.ServeHTTP(rrDis, httptest.NewRequest(http.MethodGet, "https://beeswarmmap.org/", nil))
	if rrDis.Code != http.StatusOK {
		t.Fatalf("expected pass-through when canonicalHost empty, got %d", rrDis.Code)
	}
}
