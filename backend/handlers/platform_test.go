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
)

type mockPlatformStore struct {
	cfg  models.PlatformConfig
	logs []models.AuditLogEntry
}

func (m *mockPlatformStore) AppendAuditLog(_ context.Context, entry models.AuditLogEntry) error {
	m.logs = append(m.logs, entry)
	return nil
}

func (m *mockPlatformStore) GetRecentAuditLogs(_ context.Context, _ int) ([]models.AuditLogEntry, error) {
	return m.logs, nil
}

func (m *mockPlatformStore) GetPlatformConfig(_ context.Context) (*models.PlatformConfig, error) {
	copyCfg := m.cfg
	return &copyCfg, nil
}

func (m *mockPlatformStore) SavePlatformConfig(_ context.Context, cfg models.PlatformConfig) error {
	m.cfg = cfg
	return nil
}

func TestRequirePlatformAdmin_DenyByDefaultAndGoogleOnly(t *testing.T) {
	ms := &MockStore{
		Sessions: map[string]models.Session{
			"pw-admin":     {UserID: "1", Username: "owner@example.com", Role: "site_admin", AuthProvider: "password", ExpiresAt: time.Now().Add(time.Hour)},
			"google-other": {UserID: "2", Username: "other@example.com", Role: "site_admin", AuthProvider: "google", ExpiresAt: time.Now().Add(time.Hour)},
			"google-owner": {UserID: "3", Username: "owner@example.com", Role: "collector", AuthProvider: "google", ExpiresAt: time.Now().Add(time.Hour)},
		},
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Empty allowlist denies even allowlisted-looking Google session.
	hEmpty := &Handlers{Store: ms}
	req := httptest.NewRequest(http.MethodGet, "/platform", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "google-owner"})
	rr := httptest.NewRecorder()
	hEmpty.RequirePlatformAdmin(okHandler).ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("empty allowlist: expected 403, got %d", rr.Code)
	}

	h := &Handlers{
		Store:               ms,
		PlatformAdminEmails: map[string]bool{"owner@example.com": true},
	}

	// Password session rejected even when email matches allowlist.
	reqPw := httptest.NewRequest(http.MethodGet, "/platform", nil)
	reqPw.AddCookie(&http.Cookie{Name: "session", Value: "pw-admin"})
	rrPw := httptest.NewRecorder()
	h.RequirePlatformAdmin(okHandler).ServeHTTP(rrPw, reqPw)
	if rrPw.Code != http.StatusForbidden {
		t.Fatalf("password session: expected 403, got %d", rrPw.Code)
	}

	// Non-allowlisted Google user rejected.
	reqOther := httptest.NewRequest(http.MethodGet, "/platform", nil)
	reqOther.AddCookie(&http.Cookie{Name: "session", Value: "google-other"})
	rrOther := httptest.NewRecorder()
	h.RequirePlatformAdmin(okHandler).ServeHTTP(rrOther, reqOther)
	if rrOther.Code != http.StatusForbidden {
		t.Fatalf("non-allowlisted google user: expected 403, got %d", rrOther.Code)
	}

	// Allowlisted Google user succeeds.
	reqOk := httptest.NewRequest(http.MethodGet, "/platform", nil)
	reqOk.AddCookie(&http.Cookie{Name: "session", Value: "google-owner"})
	rrOk := httptest.NewRecorder()
	h.RequirePlatformAdmin(okHandler).ServeHTTP(rrOk, reqOk)
	if rrOk.Code != http.StatusOK {
		t.Fatalf("allowlisted google owner: expected 200, got %d", rrOk.Code)
	}
}

func TestPlatformUpdateConfigHandler_AppendsAuditLog(t *testing.T) {
	ms := &MockStore{
		Sessions: map[string]models.Session{
			"google-owner": {UserID: "3", Username: "owner@example.com", AuthProvider: "google", ExpiresAt: time.Now().Add(time.Hour)},
		},
	}
	ps := &mockPlatformStore{}
	tmpl, _ := template.New("platform.html").Parse("<html>{{.Title}}</html>")
	h := &Handlers{
		Store:               ms,
		PlatformStore:       ps,
		Templates:           tmpl,
		PlatformAdminEmails: map[string]bool{"owner@example.com": true},
	}

	// Missing reason rejected.
	noReason := url.Values{"pauseIntake": {"on"}}
	reqNo := httptest.NewRequest(http.MethodPost, "/platform/config", strings.NewReader(noReason.Encode()))
	reqNo.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqNo.AddCookie(&http.Cookie{Name: "session", Value: "google-owner"})
	rrNo := httptest.NewRecorder()
	h.PlatformUpdateConfigHandler(rrNo, reqNo)
	if rrNo.Code != http.StatusBadRequest {
		t.Fatalf("missing reason: expected 400, got %d", rrNo.Code)
	}

	// Valid update persists config and writes audit log with before/after.
	form := url.Values{"pauseIntake": {"on"}, "disableAI": {"on"}, "reason": {"Incident test"}}
	req := httptest.NewRequest(http.MethodPost, "/platform/config", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: "google-owner"})
	rr := httptest.NewRecorder()
	h.PlatformUpdateConfigHandler(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("valid update: expected 303, got %d", rr.Code)
	}
	if !ps.cfg.PauseIntake || !ps.cfg.DisableAI {
		t.Fatalf("expected kill switches enabled, got %+v", ps.cfg)
	}
	if len(ps.logs) != 1 || ps.logs[0].Action != "update_platform_config" || ps.logs[0].Reason != "Incident test" {
		t.Fatalf("unexpected audit logs: %+v", ps.logs)
	}
}
