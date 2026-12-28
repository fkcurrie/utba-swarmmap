// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/service"
	"github.com/google/uuid"
)

func TestEvaluateSwarmSpam(t *testing.T) {
	now := time.Now().UTC()

	// 3 recent reports from the same formatted phone -> hard throttle (429).
	flood := []models.SwarmReport{
		{ReporterPhone: "+1 (416) 555-0199", Latitude: 43.65, Longitude: -79.38, Status: "Reported", ReportedTimestamp: now.Add(-10 * time.Minute)},
		{ReporterPhone: "1-416-555-0199", Latitude: 43.70, Longitude: -79.40, Status: "Reported", ReportedTimestamp: now.Add(-20 * time.Minute)},
		{ReporterPhone: "14165550199", Latitude: 43.75, Longitude: -79.45, Status: "Reported", ReportedTimestamp: now.Add(-30 * time.Minute)},
	}
	rateLimited, dup := evaluateSwarmSpam(flood, "14165550199", 44.0, -80.0, now)
	if !rateLimited || dup {
		t.Fatalf("expected rateLimited=true, dup=false; got %v, %v", rateLimited, dup)
	}

	// Nearby active cluster within 200m in last hour -> possibleDuplicate=true.
	nearby := []models.SwarmReport{
		{ReporterPhone: "4165550101", Latitude: 43.6532, Longitude: -79.3832, Status: "Reported", ReportedTimestamp: now.Add(-15 * time.Minute)},
	}
	rateLimited, dup = evaluateSwarmSpam(nearby, "4165550202", 43.6538, -79.3835, now)
	if rateLimited || !dup {
		t.Fatalf("expected rateLimited=false, dup=true; got %v, %v", rateLimited, dup)
	}

	// Spam/Captured nearby reports do not trigger duplicate warnings.
	closed := []models.SwarmReport{
		{ReporterPhone: "4165550101", Latitude: 43.6532, Longitude: -79.3832, Status: "Spam", ReportedTimestamp: now.Add(-5 * time.Minute)},
		{ReporterPhone: "4165550102", Latitude: 43.6532, Longitude: -79.3832, Status: "Captured", ReportedTimestamp: now.Add(-5 * time.Minute)},
	}
	_, dup = evaluateSwarmSpam(closed, "4165550303", 43.6532, -79.3832, now)
	if dup {
		t.Fatal("expected Spam/Captured nearby reports not to flag duplicate")
	}
}

func TestConfirmSwarmTurnstileAndPhoneThrottle(t *testing.T) {
	now := time.Now().UTC()
	ms := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: "existing-nearby", ReporterPhone: "4165550100", Latitude: 43.6532, Longitude: -79.3832, Status: "Reported", ReportedTimestamp: now.Add(-10 * time.Minute)},
		},
	}
	h := &Handlers{
		Store:             ms,
		TurnstileVerifier: stubTurnstile{allow: false},
	}

	makeForm := func(phone, lat, lng string) *url.Values {
		return &url.Values{
			"referenceID":   {uuid.NewString()},
			"description":   {"Big honeybee swarm on fence"},
			"latitude":      {lat},
			"longitude":     {lng},
			"intersection":  {"King & Yonge"},
			"reporterPhone": {phone},
		}
	}

	// Turnstile reject -> 403
	req := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(makeForm("4165550999", "43.70", "-79.50").Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.ConfirmSwarmHandler(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Turnstile rejects confirm_swarm, got %d", rr.Code)
	}

	// Turnstile allow + nearby active swarm -> 200 with PossibleDuplicate=true
	h.TurnstileVerifier = stubTurnstile{allow: true}
	req = httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(makeForm("4165550999", "43.6533", "-79.3833").Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	h.ConfirmSwarmHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on allowed confirm_swarm, got %d (%s)", rr.Code, rr.Body.String())
	}
	if len(ms.Swarms) != 2 || !ms.Swarms[1].PossibleDuplicate {
		t.Fatalf("expected created swarm with PossibleDuplicate=true, got %+v", ms.Swarms)
	}

	// Repeated phone flood (3 prior in last hour) -> 429
	ms.Swarms = []models.SwarmReport{
		{ID: "f1", ReporterPhone: "4165550999", Status: "Reported", ReportedTimestamp: now.Add(-5 * time.Minute)},
		{ID: "f2", ReporterPhone: "4165550999", Status: "Reported", ReportedTimestamp: now.Add(-10 * time.Minute)},
		{ID: "f3", ReporterPhone: "4165550999", Status: "Reported", ReportedTimestamp: now.Add(-20 * time.Minute)},
	}
	req = httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(makeForm("416-555-0999", "43.80", "-79.60").Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	h.ConfirmSwarmHandler(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on repeated phone flood, got %d", rr.Code)
	}
}

func TestAllowedSwarmStatusesAndSpamHidden(t *testing.T) {
	if !allowedSwarmStatuses["Spam"] {
		t.Fatal("expected Spam to be an allowed swarm status")
	}

	ms := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: "real-1", ReporterSessionID: "sess-1", Status: "Reported", ReportedTimestamp: time.Now().UTC()},
			{ID: "spam-1", ReporterSessionID: "sess-1", Status: "Spam", ReportedTimestamp: time.Now().UTC()},
		},
	}
	svc := service.NewSwarmService(ms)
	got, err := svc.GetSwarms(context.Background(), "sess-1", nil)
	if err != nil {
		t.Fatalf("GetSwarms failed: %v", err)
	}
	if len(got) != 1 || got[0].ID != "real-1" {
		t.Fatalf("expected Spam swarm to be hidden from reporter view, got %+v", got)
	}
}
