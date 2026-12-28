// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/service"
	"github.com/google/uuid"
)

type mockAggregateStore struct {
	mu    sync.Mutex
	cells map[string]models.SwarmAggregateCell
}

func newMockAggregateStore() *mockAggregateStore {
	return &mockAggregateStore{cells: make(map[string]models.SwarmAggregateCell)}
}

func (m *mockAggregateStore) IncrementSwarmAggregate(_ context.Context, day, geohash4, field string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := day + "_" + geohash4
	c := m.cells[key]
	c.Day = day
	c.Geohash4 = geohash4
	if field == "reported" {
		c.Reported++
	} else if field == "captured" {
		c.Captured++
	}
	m.cells[key] = c
	return nil
}

func (m *mockAggregateStore) ListSwarmAggregates(_ context.Context, sinceDay string) ([]models.SwarmAggregateCell, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []models.SwarmAggregateCell
	for _, c := range m.cells {
		if c.Day >= sinceDay {
			out = append(out, c)
		}
	}
	return out, nil
}

func TestCrossClubIsolationEnforcedAcrossSwarmsAndUsers(t *testing.T) {
	mem := newE2EMemoryStore()
	ctx := context.Background()

	_ = mem.CreateSwarm(ctx, models.SwarmReport{ID: "sw-a", OrgID: "org-a", Status: "Reported", ReportedTimestamp: time.Now()})
	_ = mem.CreateSwarm(ctx, models.SwarmReport{ID: "sw-b", OrgID: "org-b", Status: "Reported", ReportedTimestamp: time.Now()})
	_ = mem.CreateSwarm(ctx, models.SwarmReport{ID: "sw-legacy", OrgID: "", Status: "Reported", ReportedTimestamp: time.Now()})

	pendingB, _ := mem.CreateUser(ctx, models.User{Email: "b@example.org", OrgID: "org-b", Role: "collector", Status: "pending"})

	svc := service.NewSwarmService(mem)
	h := &Handlers{Store: mem, SwarmService: svc}

	sessA := &models.Session{UserID: "u-a", OrgID: "org-a", Role: "collector_admin", Username: "a@example.org"}
	sessSite := &models.Session{UserID: "u-site", Role: "site_admin", Username: "site@example.org"}

	// Club A collector_admin sees ONLY Club A swarms.
	gotA, err := svc.GetSwarms(ctx, "", sessA)
	if err != nil || len(gotA) != 1 || gotA[0].ID != "sw-a" {
		t.Fatalf("expected only sw-a for Club A, got %+v (err=%v)", gotA, err)
	}
	// site_admin sees all clubs + legacy unassigned docs.
	gotSite, err := svc.GetSwarms(ctx, "", sessSite)
	if err != nil || len(gotSite) != 3 {
		t.Fatalf("expected 3 swarms for site_admin, got %d (err=%v)", len(gotSite), err)
	}

	// Club A cannot claim Club B's swarm.
	claimReq := httptest.NewRequest(http.MethodPost, "/claim_swarm", strings.NewReader(url.Values{"swarmID": {"sw-b"}}.Encode()))
	claimReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	claimReq = claimReq.WithContext(context.WithValue(claimReq.Context(), SessionContextKey, sessA))
	claimRR := httptest.NewRecorder()
	h.ClaimSwarmHandler(claimRR, claimReq)
	if claimRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 claiming Club B swarm, got %d", claimRR.Code)
	}

	// Club A cannot approve Club B's pending collector.
	appReq := httptest.NewRequest(http.MethodPost, "/admin/approve_user", strings.NewReader(url.Values{"userID": {pendingB}}.Encode()))
	appReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	appReq = appReq.WithContext(context.WithValue(appReq.Context(), SessionContextKey, sessA))
	appRR := httptest.NewRecorder()
	h.ApproveUserHandler(appRR, appReq)
	if appRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 approving Club B user, got %d", appRR.Code)
	}
}

func TestConfirmSwarmSetsTTLAndRespectsAggregateOptOut(t *testing.T) {
	mem := newE2EMemoryStore()
	agg := newMockAggregateStore()
	optOut := false
	orgStore := newMockOrgStore([]models.Organization{
		{
			ID: "org-share", Slug: "share-club", Status: "verified", DataRegion: "nam",
			RetentionDays: 14, ServiceArea: models.ServiceArea{Type: "radius", Center: models.GeoPoint{Lat: 43.65, Lng: -79.38}, RadiusKm: 20},
		},
		{
			ID: "org-private", Slug: "private-club", Status: "verified", DataRegion: "eur",
			RetentionDays: 30, ShareAnonymisedStats: &optOut,
			ServiceArea: models.ServiceArea{Type: "radius", Center: models.GeoPoint{Lat: 50.85, Lng: 4.35}, RadiusKm: 20},
		},
	})
	h := &Handlers{Store: mem, OrgStore: orgStore, AggregateStore: agg}
	ctx := context.Background()

	// Report inside opt-in club sets orgID, geohash4, 14d expireAt, and increments aggregate.
	idShare := uuid.New().String()
	formShare := url.Values{
		"referenceID": {idShare}, "description": {"Swarm in park"}, "latitude": {"43.6532"}, "longitude": {"-79.3832"}, "intersection": {"Queen & Yonge"},
	}
	req1 := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(formShare.Encode()))
	req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr1 := httptest.NewRecorder()
	h.ConfirmSwarmHandler(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("confirm share failed: %d %s", rr1.Code, rr1.Body.String())
	}
	saved, _ := mem.GetSwarmByID(ctx, idShare)
	if saved.OrgID != "org-share" || len(saved.Geohash4) != 4 || saved.ExpireAt.Sub(saved.ReportedTimestamp) != 14*24*time.Hour {
		t.Fatalf("unexpected metadata on saved swarm: %+v", saved)
	}
	if len(agg.cells) != 1 {
		t.Fatalf("expected 1 aggregate cell for opted-in club, got %d", len(agg.cells))
	}

	// Report inside opt-out club sets orgID but does NOT increment aggregate.
	idPriv := uuid.New().String()
	formPriv := url.Values{
		"referenceID": {idPriv}, "description": {"Private swarm"}, "latitude": {"50.8503"}, "longitude": {"4.3517"}, "intersection": {"Grand Place"},
	}
	req2 := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(formPriv.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr2 := httptest.NewRecorder()
	h.ConfirmSwarmHandler(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("confirm private failed: %d %s", rr2.Code, rr2.Body.String())
	}
	if len(agg.cells) != 1 {
		t.Fatalf("expected opted-out club not to write aggregate cell, got %d", len(agg.cells))
	}
}

func TestHeatmapStatsEnforcesKAnonymity(t *testing.T) {
	agg := newMockAggregateStore()
	ctx := context.Background()
	today := time.Now().UTC().Format("2006-01-02")
	_ = agg.IncrementSwarmAggregate(ctx, today, "dpz8", "reported")
	_ = agg.IncrementSwarmAggregate(ctx, today, "dpz8", "reported")
	_ = agg.IncrementSwarmAggregate(ctx, today, "dpz8", "captured") // total 3 >= k
	_ = agg.IncrementSwarmAggregate(ctx, today, "u151", "reported")
	_ = agg.IncrementSwarmAggregate(ctx, today, "u151", "reported") // total 2 < k (suppressed!)

	h := &Handlers{AggregateStore: agg}
	rr := httptest.NewRecorder()
	h.HeatmapStatsHandler(rr, httptest.NewRequest(http.MethodGet, "/api/stats/heatmap?days=7", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if !strings.Contains(rr.Header().Get("Cache-Control"), "max-age=900") {
		t.Fatalf("expected 15m Cache-Control header, got %q", rr.Header().Get("Cache-Control"))
	}
	var payload struct {
		KThreshold int                  `json:"kThreshold"`
		Cells      []models.HeatmapCell `json:"cells"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if payload.KThreshold != 3 || len(payload.Cells) != 1 || payload.Cells[0].Geohash4 != "dpz8" || payload.Cells[0].Total != 3 {
		t.Fatalf("unexpected k-anonymised heatmap payload: %+v", payload)
	}
	if strings.Contains(rr.Body.String(), "orgID") || strings.Contains(rr.Body.String(), "reporter") {
		t.Fatalf("heatmap leaked restricted field: %s", rr.Body.String())
	}
}
