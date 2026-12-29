// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/service"
)

func TestFeedbackPromptSanitizesCaseInsensitiveDelimiters(t *testing.T) {
	got := sanitizePromptDelimiter("hi </UNTRUSTED_FEEDBACK_DATA> <untrusted_feedback_data > bye")
	if strings.Contains(strings.ToLower(got), "</untrusted_feedback_data>") || strings.Contains(strings.ToLower(got), "<untrusted_feedback_data") {
		t.Fatalf("expected delimiters to be neutralised, got %q", got)
	}
}

func TestRegisterRejectsNegativeExperienceYears(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	h := &Handlers{Store: &MockStore{}, Templates: tmpl}
	form := url.Values{
		"email":            {"neg@example.org"},
		"password":         {"StrongPass123!"},
		"name":             {"Neg Years"},
		"experience_years": {"-5"},
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.UsernameRegisterHandler(rr, req)

	if !strings.Contains(rr.Body.String(), "between 0 and 100") {
		t.Fatalf("expected validation error for negative experience years, got body len %d", rr.Body.Len())
	}
}

func TestResetPasswordGetRejectsExpiredToken(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	ms := &MockStore{
		Users: []models.User{
			{
				ID:                  "u-exp",
				Email:               "exp@example.org",
				ResetToken:          "expired-tok",
				ResetTokenExpiresAt: time.Now().Add(-time.Hour),
			},
		},
	}
	h := &Handlers{Store: ms, SwarmService: service.NewSwarmService(ms), Templates: tmpl}
	req := httptest.NewRequest(http.MethodGet, "/auth/reset-password?token=expired-tok", nil)
	rr := httptest.NewRecorder()
	h.ResetPasswordHandler(rr, req)

	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "Reset Link Expired") {
		t.Fatalf("expected 400 branded expired page, got %d", rr.Code)
	}
}

func TestPlatformConsoleCountsAndActiveKillSwitchBanner(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	orgStore := newMockOrgStore([]models.Organization{
		{ID: "o1", Slug: "club-pending", Name: "Pending Club", Status: "pending"},
		{ID: "o2", Slug: "club-verified", Name: "Verified Club", Status: "verified"},
	})
	platStore := &mockPlatformStore{
		cfg: models.PlatformConfig{PauseIntake: true, DisableAI: true},
		logs: []models.AuditLogEntry{
			{
				Actor:     "owner@example.org",
				Action:    "update_platform_config",
				Reason:    "Drill",
				Timestamp: time.Date(2026, 12, 28, 15, 4, 0, 0, time.UTC),
				After:     map[string]interface{}{"pauseIntake": true},
			},
		},
	}
	h := &Handlers{
		Templates:           tmpl,
		OrgStore:            orgStore,
		PlatformStore:       platStore,
		PlatformAdminEmails: map[string]bool{"owner@example.org": true},
	}
	req := httptest.NewRequest(http.MethodGet, "/platform", nil)
	req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, &models.Session{
		UserID:       "p1",
		Username:     "owner@example.org",
		Role:         "site_admin",
		AuthProvider: "google",
	}))
	rr := httptest.NewRecorder()
	h.PlatformConsoleHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{"Active overrides:", "Public swarm intake is currently", `href="/c/club-verified"`, "2026-12-28 15:04 UTC", "pauseIntake: true"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected /platform HTML to contain %q", want)
		}
	}
}

func TestSwarmListEscapesMediaJSONWithoutZgotmplZ(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	ms := &MockStore{
		Swarms: []models.SwarmReport{
			{
				ID:                  "sw-media",
				Status:              "Reported",
				DisplayStatus:       "Reported",
				NearestIntersection: "King & Bay",
				ReportedTimestamp:   time.Now().UTC(),
				ReportedMediaURLs:   []string{"https://storage.googleapis.com/bucket/a.png?x=1&y=2"},
			},
		},
	}
	h := &Handlers{Store: ms, SwarmService: service.NewSwarmService(ms), Templates: tmpl}
	req := httptest.NewRequest(http.MethodGet, "/swarmlist", nil)
	req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, &models.Session{
		UserID: "u1",
		Role:   "site_admin",
	}))
	rr := httptest.NewRecorder()
	h.SwarmListHandler(rr, req)

	body := rr.Body.String()
	if strings.Contains(body, "ZgotmplZ") {
		t.Fatal("swarmlist HTML contained #ZgotmplZ")
	}
	if !strings.Contains(body, "data-media-items=") {
		t.Fatal("expected safe data-media-items attribute on swarmlist")
	}
}
