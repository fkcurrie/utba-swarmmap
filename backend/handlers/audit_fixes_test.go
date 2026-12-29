// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func TestLoginPageRedirectsWhenSignedIn(t *testing.T) {
	signer, err := NewSessionSigner([]byte("test-secret-key-at-least-32-bytes-long!"), nil, time.Hour)
	if err != nil {
		t.Fatalf("NewSessionSigner failed: %v", err)
	}
	sess := &models.Session{
		UserID:   "u1",
		Username: "alice@example.org",
		Role:     "collector",
	}
	token, err := signer.Sign(sess)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	h := &Handlers{SessionSigner: signer}
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: token})
	rr := httptest.NewRecorder()
	h.LoginPageHandler(rr, req)

	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/dashboard" {
		t.Fatalf("expected 303 -> /dashboard, got %d -> %q", rr.Code, rr.Header().Get("Location"))
	}
}

func TestMapHandlerRendersActiveClubBanner(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("failed to parse templates: %v", err)
	}
	orgStore := &mockOrgStore{
		orgs: map[string]models.Organization{
			"org-to": {ID: "org-to", Slug: "toronto-bees", Name: "Toronto Beekeepers", Status: "verified"},
		},
	}
	h := &Handlers{Templates: tmpl, OrgStore: orgStore}

	req := httptest.NewRequest(http.MethodGet, "/map?org=toronto-bees", nil)
	rr := httptest.NewRecorder()
	h.MapHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "Showing local reports for") || !strings.Contains(body, "Toronto Beekeepers") {
		t.Fatal("expected club banner for verified ?org= slug")
	}
}
