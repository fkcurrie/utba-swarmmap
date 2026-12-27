// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func TestSessionSigner_SignVerifyAndDualKeyRotation(t *testing.T) {
	oldKey := []byte(strings.Repeat("a", 32))
	newKey := []byte(strings.Repeat("b", 32))

	if _, err := NewSessionSigner([]byte("too-short"), nil, time.Hour); err != ErrSessionKeyTooShort {
		t.Fatalf("expected ErrSessionKeyTooShort, got %v", err)
	}
	if _, err := NewSessionSigner(newKey, []byte("short"), time.Hour); err != ErrSessionKeyTooShort {
		t.Fatalf("expected ErrSessionKeyTooShort for previous key, got %v", err)
	}

	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	oldSigner, err := NewSessionSigner(oldKey, nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	oldSigner.Now = func() time.Time { return now }

	token, err := oldSigner.Sign(&models.Session{
		UserID:       "u-1",
		Username:     "admin@example.com",
		Role:         "site_admin",
		AuthProvider: "google",
		TokenVersion: 2,
	})
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	// Verify with rotated dual-key signer (newKey current, oldKey previous)
	rotated, err := NewSessionSigner(newKey, oldKey, 24*time.Hour)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rotated.Now = func() time.Time { return now.Add(time.Hour) }

	got, err := rotated.Verify(token)
	if err != nil {
		t.Fatalf("Verify with previous key failed: %v", err)
	}
	if got.UserID != "u-1" || got.TokenVersion != 2 || got.CSRFToken == "" {
		t.Fatalf("unexpected session payload: %+v", got)
	}

	// Tampered payload rejected
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 dot-separated parts, got %d", len(parts))
	}
	tampered := parts[0] + "." + parts[1] + "x." + parts[2]
	if _, err := rotated.Verify(tampered); err != ErrInvalidToken {
		t.Fatalf("expected ErrInvalidToken for tampered payload, got %v", err)
	}

	// Wrong key signer rejects
	wrongSigner, _ := NewSessionSigner([]byte(strings.Repeat("c", 32)), nil, time.Hour)
	if _, err := wrongSigner.Verify(token); err != ErrInvalidToken {
		t.Fatalf("expected ErrInvalidToken for wrong key, got %v", err)
	}

	// Expired token rejected
	rotated.Now = func() time.Time { return now.Add(25 * time.Hour) }
	if _, err := rotated.Verify(token); err != ErrExpiredToken {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}

func TestGetSessionAndRequirePlatformAdminCSRF(t *testing.T) {
	signer, err := NewSessionSigner([]byte(strings.Repeat("k", 32)), nil, time.Hour)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	h := &Handlers{
		SessionSigner:       signer,
		PlatformAdminEmails: map[string]bool{"owner@example.com": true},
		PlatformStore:       &mockPlatformStore{},
	}

	sess := &models.Session{
		UserID:       "p-1",
		Username:     "owner@example.com",
		Role:         "site_admin",
		AuthProvider: "google",
		CSRFToken:    "csrf-123",
	}
	tok, err := signer.Sign(sess)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	handler := h.RequirePlatformAdmin(h.VerifyCSRF(http.HandlerFunc(h.PlatformUpdateConfigHandler)))

	// Missing CSRF token must be rejected (403)
	req := httptest.NewRequest(http.MethodPost, "/platform/config", bytes.NewBufferString("reason=test"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: tok})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing CSRF token on /platform/config, got %d", rec.Code)
	}

	// Valid CSRF token passes (303 redirect)
	reqOK := httptest.NewRequest(http.MethodPost, "/platform/config", bytes.NewBufferString("reason=test&csrf_token=csrf-123"))
	reqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOK.AddCookie(&http.Cookie{Name: "session", Value: tok})
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 with valid CSRF token on /platform/config, got %d", recOK.Code)
	}
}

func TestVerifyTokenVersion(t *testing.T) {
	ms := &MockStore{
		Users: []models.User{
			{ID: "u-1", Email: "beekeeper@example.com", TokenVersion: 3},
		},
	}
	h := &Handlers{Store: ms}
	okHandler := h.VerifyTokenVersion(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Stale token version -> 401
	reqStale := httptest.NewRequest(http.MethodPost, "/admin/promote_user", nil)
	ctxStale := context.WithValue(reqStale.Context(), SessionContextKey, &models.Session{
		UserID: "u-1", Username: "beekeeper@example.com", TokenVersion: 2,
	})
	recStale := httptest.NewRecorder()
	okHandler.ServeHTTP(recStale, reqStale.WithContext(ctxStale))
	if recStale.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale tokenVersion, got %d", recStale.Code)
	}

	// Matching token version -> 200
	reqOK := httptest.NewRequest(http.MethodPost, "/admin/promote_user", nil)
	ctxOK := context.WithValue(reqOK.Context(), SessionContextKey, &models.Session{
		UserID: "u-1", Username: "beekeeper@example.com", TokenVersion: 3,
	})
	recOK := httptest.NewRecorder()
	okHandler.ServeHTTP(recOK, reqOK.WithContext(ctxOK))
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching tokenVersion, got %d", recOK.Code)
	}
}
