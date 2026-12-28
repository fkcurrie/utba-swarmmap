// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func TestAboutHandler_RendersProjectOverview(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("failed to parse templates: %v", err)
	}
	h := &Handlers{
		Templates: tmpl,
		Version:   "1.2.0",
		BuildDate: "2026-12-28",
		SiteConfig: models.SiteConfig{
			AppName:      "Bee Swarm Map",
			ContactEmail: "contact@beeswarmmap.org",
		},
	}

	rr := httptest.NewRecorder()
	h.AboutHandler(rr, httptest.NewRequest(http.MethodGet, "/about", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /about: expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"About Bee Swarm Map",
		"independent volunteer project",
		"How it works",
		"Privacy and where data lives",
		"Free and open source",
		"contact@beeswarmmap.org",
		"href=\"/changelog\"",
		"https://docs.beeswarmmap.org/self-hosting/",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /about missing %q", want)
		}
	}
	if strings.Contains(body, "whatsNewBadge") || strings.Contains(body, "swarmmap_seen_version") {
		t.Errorf("GET /about should not include legacy whatsNewBadge or swarmmap_seen_version")
	}
}

func TestChangelogHandler_RendersMonthlyReleaseNotes(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("failed to parse templates: %v", err)
	}
	h := &Handlers{
		Templates: tmpl,
		Version:   "1.2.0",
		BuildDate: "2026-12-28",
	}

	rr := httptest.NewRecorder()
	h.ChangelogHandler(rr, httptest.NewRequest(http.MethodGet, "/changelog", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /changelog: expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"Changelog",
		"v1.2.0",
		"December 2026",
		"Stronger input and upload protections",
		"href=\"/about\"",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /changelog missing %q", want)
		}
	}
}
