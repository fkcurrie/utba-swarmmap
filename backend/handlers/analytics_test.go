// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/analytics"
	"github.com/fkcurrie/utba-swarmmap/models"
)

type stubAnalyticsStore struct {
	recorded []analytics.EventRecord
	summary  analytics.Summary
}

func (s *stubAnalyticsStore) RecordAnalyticsEvent(_ context.Context, evt analytics.EventRecord) error {
	s.recorded = append(s.recorded, evt)
	return nil
}

func (s *stubAnalyticsStore) GetAnalyticsSummary(_ context.Context, _ int) (analytics.Summary, error) {
	return s.summary, nil
}

func TestTrackEventHandlerAllowlistAndBotFilter(t *testing.T) {
	as := &stubAnalyticsStore{}
	h := &Handlers{AnalyticsStore: as}
	browserUA := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"

	// Valid page_view with referrer URL & proxy geo headers (no raw IP kept).
	req := httptest.NewRequest(http.MethodPost, "/api/track_event", bytes.NewBufferString(`{"type":"page_view","key":"home","referrer":"https://www.google.ca/search?q=bees"}`))
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("CF-IPCountry", "CA")
	req.Header.Set("CF-Region-Code", "ON")
	req.Header.Set("CF-IPCity", "Toronto")
	rr := httptest.NewRecorder()
	h.TrackEventHandler(rr, req)
	if rr.Code != http.StatusOK || len(as.recorded) != 1 {
		t.Fatalf("expected 200 and 1 recorded event, got %d (len=%d)", rr.Code, len(as.recorded))
	}
	got := as.recorded[0]
	if got.Referrer != "search" || got.Geo.Country != "CA" || got.Geo.Region != "CA-ON" || got.Geo.City != "Toronto (CA)" {
		t.Fatalf("unexpected recorded event: %+v", got)
	}

	// Valid click event.
	reqClick := httptest.NewRequest(http.MethodPost, "/api/track_event", bytes.NewBufferString(`{"type":"click","key":"report_swarm_open"}`))
	reqClick.Header.Set("User-Agent", browserUA)
	rrClick := httptest.NewRecorder()
	h.TrackEventHandler(rrClick, reqClick)
	if rrClick.Code != http.StatusOK || len(as.recorded) != 2 {
		t.Fatalf("expected click recorded, got %d (len=%d)", rrClick.Code, len(as.recorded))
	}

	// Bot UA ignored without recording.
	reqBot := httptest.NewRequest(http.MethodPost, "/api/track_event", bytes.NewBufferString(`{"type":"page_view","key":"home"}`))
	reqBot.Header.Set("User-Agent", "Googlebot/2.1 (+http://www.google.com/bot.html)")
	rrBot := httptest.NewRecorder()
	h.TrackEventHandler(rrBot, reqBot)
	if rrBot.Code != http.StatusOK || !strings.Contains(rrBot.Body.String(), "ignored") || len(as.recorded) != 2 {
		t.Fatalf("expected bot ignored, got %d %s (len=%d)", rrBot.Code, rrBot.Body.String(), len(as.recorded))
	}

	// Unknown page/click/type rejected with 400.
	for _, body := range []string{
		`{"type":"page_view","key":"/secret?email=a@b.com"}`,
		`{"type":"click","key":"arbitrary_event"}`,
		`{"type":"invalid","key":"home"}`,
	} {
		rBad := httptest.NewRequest(http.MethodPost, "/api/track_event", bytes.NewBufferString(body))
		rBad.Header.Set("User-Agent", browserUA)
		wBad := httptest.NewRecorder()
		h.TrackEventHandler(wBad, rBad)
		if wBad.Code != http.StatusBadRequest {
			t.Errorf("body %s: expected 400, got %d", body, wBad.Code)
		}
	}
}

func TestAnalyticsAPIHandlerRBAC(t *testing.T) {
	as := &stubAnalyticsStore{
		summary: analytics.Summary{
			TotalPageViews: 12,
			TotalClicks:    5,
			DailyPageViews: map[string]int64{"2026-12-28": 12},
			Pages:          []analytics.NamedCount{{Label: "home", Count: 8}},
			Clicks: []analytics.NamedCount{
				{Label: "report_swarm_open", Count: 3},
				{Label: "claim_swarm", Count: 2},
			},
			Referrers: []analytics.NamedCount{{Label: "search", Count: 6}},
			Countries: []analytics.NamedCount{{Label: "CA", Count: 12}},
			Regions:   []analytics.NamedCount{{Label: "CA-ON", Count: 10}},
			Cities:    []analytics.NamedCount{{Label: "Toronto, ON (CA)", Count: 9}},
			ISPs:      []analytics.NamedCount{{Label: "Bell Canada", Count: 5}},
		},
	}
	h := &Handlers{
		Store:               &MockStore{},
		AnalyticsStore:      as,
		PlatformAdminEmails: map[string]bool{"owner@example.org": true},
	}
	mw := h.RequireAnalyticsAdmin(http.HandlerFunc(h.AnalyticsAPIHandler))

	// Collector & collector_admin denied (403).
	for _, sess := range []*models.Session{
		{UserID: "c1", Role: "collector", Username: "c@example.org"},
		{UserID: "ca1", Role: "collector_admin", Username: "ca@example.org"},
		{UserID: "p-pw", Role: "collector", Username: "owner@example.org", AuthProvider: "password"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/analytics?range=30d", nil)
		req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, sess))
		rr := httptest.NewRecorder()
		mw.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("role=%s provider=%s: expected 403, got %d", sess.Role, sess.AuthProvider, rr.Code)
		}
	}

	// site_admin and Google OAuth platform owner allowed (200).
	for _, sess := range []*models.Session{
		{UserID: "sa1", Role: "site_admin", Username: "admin@example.org"},
		{UserID: "po1", Role: "collector", Username: "owner@example.org", AuthProvider: "google"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/analytics?range=12m", nil)
		req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, sess))
		rr := httptest.NewRecorder()
		mw.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("role=%s provider=%s: expected 200, got %d", sess.Role, sess.AuthProvider, rr.Code)
		}
		var resp analyticsAPIResponse
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.Range != "12m" || resp.Summary.TotalPageViews != 12 || len(resp.CollectorClicks) != 1 || len(resp.PublicClicks) != 1 {
			t.Fatalf("unexpected analytics payload: %+v", resp)
		}
	}
}

func TestAdminAndPlatformTemplatesRenderAnalyticsPanel(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	for _, tc := range []struct {
		name string
		data map[string]interface{}
	}{
		{"admin.html", map[string]interface{}{"User": &models.Session{Role: "site_admin", CSRFToken: "t"}, "Site": models.DefaultSiteConfig(), "AllSwarms": []models.SwarmReport{}, "PendingUsers": []models.User{}, "AllUsers": []models.User{}}},
		{"platform.html", map[string]interface{}{"User": &models.Session{Role: "site_admin", AuthProvider: "google", CSRFToken: "t"}, "Site": models.DefaultSiteConfig(), "Config": models.PlatformConfig{}}},
	} {
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, tc.name, tc.data); err != nil {
			t.Fatalf("render %s: %v", tc.name, err)
		}
		body := buf.String()
		for _, want := range []string{"analyticsPanelSection", "analyticsTotalViews", "analyticsCitiesBody", "analyticsISPsBody", `data-range="24h"`, `data-range="12m"`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q", tc.name, want)
			}
		}
	}
}
