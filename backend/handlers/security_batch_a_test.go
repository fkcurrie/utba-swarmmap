// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/google/uuid"
)

func TestClientIPUsesRightmostForwardedFor(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.99")
	if got := clientIP(req); got != "203.0.113.99" {
		t.Fatalf("expected rightmost X-Forwarded-For IP 203.0.113.99, got %q", got)
	}
}

func TestListOrganizationsOmitsContactEmail(t *testing.T) {
	orgStore := newMockOrgStore([]models.Organization{
		{
			ID:           "org-1",
			Slug:         "verified-club",
			Name:         "Verified Club",
			Status:       "verified",
			DataRegion:   "nam",
			ContactEmail: "private-coordinator@example.org",
		},
	})
	h := &Handlers{OrgStore: orgStore}
	rr := httptest.NewRecorder()
	h.ListOrganizationsHandler(rr, httptest.NewRequest(http.MethodGet, "/api/organizations", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "private-coordinator@example.org") || strings.Contains(rr.Body.String(), "contactEmail") {
		t.Fatalf("public /api/organizations leaked contactEmail: %s", rr.Body.String())
	}
}

func TestConfirmSwarmIgnoresSpoofedSessionFormFieldAndCapsLengths(t *testing.T) {
	mem := newE2EMemoryStore()
	h := &Handlers{Store: mem}
	ctx := context.Background()

	refID := uuid.New().String()
	form := url.Values{
		"referenceID":       {refID},
		"description":       {"Active cluster"},
		"latitude":          {"43.6532"},
		"longitude":         {"-79.3832"},
		"intersection":      {"Queen & Yonge"},
		"reporterSessionId": {"victim-session-id"},
	}
	req := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "reporter_session", Value: "attacker-cookie-id"})
	rr := httptest.NewRecorder()
	h.ConfirmSwarmHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}
	saved, _ := mem.GetSwarmByID(ctx, refID)
	if saved == nil || saved.ReporterSessionID != "attacker-cookie-id" {
		t.Fatalf("expected cookie session attribution, got %+v", saved)
	}

	// Oversized description must be rejected.
	badForm := url.Values{
		"referenceID":  {uuid.New().String()},
		"description":  {strings.Repeat("a", 2001)},
		"latitude":     {"43.6532"},
		"longitude":    {"-79.3832"},
		"intersection": {"Queen & Yonge"},
	}
	badReq := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRR := httptest.NewRecorder()
	h.ConfirmSwarmHandler(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized description, got %d", badRR.Code)
	}
}
