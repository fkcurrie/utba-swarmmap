// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAboutHandler_RendersMonthlyReleaseNotes(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("failed to parse templates: %v", err)
	}
	h := &Handlers{
		Templates: tmpl,
		Version:   "0.6.0",
		BuildDate: "2026-12-27",
	}

	rr := httptest.NewRecorder()
	h.AboutHandler(rr, httptest.NewRequest(http.MethodGet, "/about", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /about: expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{"v0.6.0", "December 2026", "Stronger input and upload protections"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /about missing %q", want)
		}
	}
}
