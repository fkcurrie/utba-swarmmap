// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func postAssignSwarm(h *Handlers, sess *models.Session, vals url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/assign_swarm", strings.NewReader(vals.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, sess))
	rr := httptest.NewRecorder()
	h.AssignSwarmHandler(rr, req)
	return rr
}

func TestAdminDispatchToCatcher(t *testing.T) {
	mem := newE2EMemoryStore()
	ctx := context.Background()

	_ = mem.CreateSwarm(ctx, models.SwarmReport{
		ID:                  "sw-a",
		OrgID:               "org-a",
		Status:              "Reported",
		NearestIntersection: "Queen & Broadview",
		ReportedTimestamp:   time.Now(),
	})

	collectorA1, _ := mem.CreateUser(ctx, models.User{
		Email: "catcher1@club-a.org", Name: "Alice Catcher", OrgID: "org-a", Role: "collector", Status: "approved",
	})
	collectorA2, _ := mem.CreateUser(ctx, models.User{
		Email: "catcher2@club-a.org", Name: "Bob Catcher", OrgID: "org-a", Role: "collector", Status: "approved",
	})
	pendingA, _ := mem.CreateUser(ctx, models.User{
		Email: "pending@club-a.org", Name: "Pending User", OrgID: "org-a", Role: "collector", Status: "pending",
	})
	collectorB, _ := mem.CreateUser(ctx, models.User{
		Email: "catcher@club-b.org", Name: "Other Club", OrgID: "org-b", Role: "collector", Status: "approved",
	})

	h := &Handlers{Store: mem}

	adminA := &models.Session{UserID: "admin-a", OrgID: "org-a", Role: "collector_admin", Username: "admin@club-a.org"}
	userA := &models.Session{UserID: collectorA1, OrgID: "org-a", Role: "collector", Username: "catcher1@club-a.org"}
	siteAdmin := &models.Session{UserID: "site-admin", Role: "site_admin", Username: "site@beeswarmmap.org"}

	// 1. Regular collector cannot assign to another catcher.
	rr := postAssignSwarm(h, userA, url.Values{"swarmID": {"sw-a"}, "action": {"assign"}, "collectorID": {collectorA2}})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("collector assigning to other user: want 403, got %d", rr.Code)
	}

	// 2. Club admin cannot dispatch to a collector in another club.
	rr = postAssignSwarm(h, adminA, url.Values{"swarmID": {"sw-a"}, "action": {"assign"}, "collectorID": {collectorB}})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("cross-club dispatch: want 403, got %d", rr.Code)
	}

	// 3. Club admin cannot dispatch to a non-existent user ID (403 avoids enumeration).
	rr = postAssignSwarm(h, adminA, url.Values{"swarmID": {"sw-a"}, "action": {"assign"}, "collectorID": {"does-not-exist"}})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("unknown target dispatch: want 403, got %d", rr.Code)
	}

	// 4. Club admin cannot dispatch to a pending user in their own club.
	rr = postAssignSwarm(h, adminA, url.Values{"swarmID": {"sw-a"}, "action": {"assign"}, "collectorID": {pendingA}})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("pending target dispatch: want 400, got %d", rr.Code)
	}

	// 5. Site admin cannot cross-wire a Club A swarm to a Club B catcher.
	rr = postAssignSwarm(h, siteAdmin, url.Values{"swarmID": {"sw-a"}, "action": {"assign"}, "collectorID": {collectorB}})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("site_admin cross-club dispatch: want 403, got %d", rr.Code)
	}

	// 6. Club admin dispatches open swarm to approved same-org catcher.
	rr = postAssignSwarm(h, adminA, url.Values{"swarmID": {"sw-a"}, "action": {"assign"}, "collectorID": {collectorA1}})
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("admin dispatch: want 303, got %d (%s)", rr.Code, rr.Body.String())
	}
	swarms, _ := mem.GetAllSwarms(ctx)
	if len(swarms) != 1 || swarms[0].AssignedCollectorID != collectorA1 || swarms[0].AssignedCollectorEmail != "catcher1@club-a.org" || swarms[0].Status != "Claimed" {
		t.Fatalf("unexpected swarm state after dispatch: %+v", swarms)
	}

	// 7. Club admin reassigns claimed swarm to a second approved same-org catcher.
	rr = postAssignSwarm(h, adminA, url.Values{"swarmID": {"sw-a"}, "action": {"assign"}, "collectorID": {collectorA2}})
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("admin reassign: want 303, got %d (%s)", rr.Code, rr.Body.String())
	}
	swarms, _ = mem.GetAllSwarms(ctx)
	if swarms[0].AssignedCollectorID != collectorA2 || swarms[0].AssignedCollectorEmail != "catcher2@club-a.org" {
		t.Fatalf("unexpected swarm state after reassign: %+v", swarms[0])
	}
}

func TestDashboardShowsSameOrgDispatchOptionsOnlyForAdmins(t *testing.T) {
	mem := newE2EMemoryStore()
	ctx := context.Background()

	_ = mem.CreateSwarm(ctx, models.SwarmReport{
		ID:                  "sw-a",
		OrgID:               "org-a",
		Status:              "Reported",
		NearestIntersection: "Queen & Broadview",
		ReportedTimestamp:   time.Now(),
	})
	_ = mem.CreateSwarm(ctx, models.SwarmReport{
		ID:                     "sw-team",
		OrgID:                  "org-a",
		Status:                 "Claimed",
		AssignedCollectorID:    "c-a",
		AssignedCollectorEmail: "alice@club-a.org",
		NearestIntersection:    "King & Spadina",
		ReportedTimestamp:      time.Now(),
	})
	_, _ = mem.CreateUser(ctx, models.User{Email: "alice@club-a.org", Name: "Alice Club A", OrgID: "org-a", Role: "collector", Status: "approved"})
	_, _ = mem.CreateUser(ctx, models.User{Email: "pending@club-a.org", Name: "Pending Club A", OrgID: "org-a", Role: "collector", Status: "pending"})
	_, _ = mem.CreateUser(ctx, models.User{Email: "bob@club-b.org", Name: "Bob Club B", OrgID: "org-b", Role: "collector", Status: "approved"})

	tmpl := template.Must(template.New("dashboard.html").Parse(`
{{- define "header.html"}}{{end}}{{define "footer.html"}}{{end -}}
{{range $swarm := .AvailableSwarms}}AVAIL:{{$swarm.ID}}
{{if $.ShowCollectorAdmin}}{{range (index $.DispatchOptions $swarm.ID)}}OPT:{{$swarm.ID}}:{{.DisplayName}}{{end}}{{end}}{{end}}
{{range .TeamSwarms}}TEAM:{{.ID}}:{{.AssignedCollectorEmail}}{{end}}`))

	h := &Handlers{Store: mem, Templates: tmpl}

	adminReq := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	adminReq = adminReq.WithContext(context.WithValue(adminReq.Context(), SessionContextKey, &models.Session{
		UserID: "admin-a", OrgID: "org-a", Role: "collector_admin", Username: "admin@club-a.org",
	}))
	adminRR := httptest.NewRecorder()
	h.DashboardHandler(adminRR, adminReq)
	body := adminRR.Body.String()
	if !strings.Contains(body, "OPT:sw-a:Alice Club A") {
		t.Fatalf("expected same-org approved collector in admin dropdown, got:\n%s", body)
	}
	if strings.Contains(body, "Pending Club A") || strings.Contains(body, "Bob Club B") {
		t.Fatalf("unexpected pending or cross-org user in admin dropdown:\n%s", body)
	}
	if !strings.Contains(body, "TEAM:sw-team:alice@club-a.org") {
		t.Fatalf("expected team assignment row for admin, got:\n%s", body)
	}

	colReq := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	colReq = colReq.WithContext(context.WithValue(colReq.Context(), SessionContextKey, &models.Session{
		UserID: "other-a", OrgID: "org-a", Role: "collector", Username: "other@club-a.org",
	}))
	colRR := httptest.NewRecorder()
	h.DashboardHandler(colRR, colReq)
	if strings.Contains(colRR.Body.String(), "OPT:") || strings.Contains(colRR.Body.String(), "TEAM:") {
		t.Fatalf("regular collector must not see dispatch options or team table:\n%s", colRR.Body.String())
	}
}

func TestConcurrentClaimRaceSingleWinner(t *testing.T) {
	mem := newE2EMemoryStore()
	ctx := context.Background()

	_ = mem.CreateSwarm(ctx, models.SwarmReport{
		ID:                "sw-race",
		OrgID:             "org-a",
		Status:            "Reported",
		ReportedTimestamp: time.Now(),
	})

	h := &Handlers{Store: mem}
	c1 := &models.Session{UserID: "c-1", OrgID: "org-a", Role: "collector", Username: "c1@club-a.org"}
	c2 := &models.Session{UserID: "c-2", OrgID: "org-a", Role: "collector", Username: "c2@club-a.org"}

	start := make(chan struct{})
	codes := make([]int, 2)
	var wg sync.WaitGroup
	for idx, sess := range []*models.Session{c1, c2} {
		wg.Add(1)
		go func(i int, s *models.Session) {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/claim_swarm", strings.NewReader(url.Values{"swarmID": {"sw-race"}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, s))
			rr := httptest.NewRecorder()
			h.ClaimSwarmHandler(rr, req)
			codes[i] = rr.Code
		}(idx, sess)
	}
	close(start)
	wg.Wait()

	wins, conflicts := 0, 0
	for _, code := range codes {
		switch code {
		case http.StatusSeeOther:
			wins++
		case http.StatusConflict:
			conflicts++
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("expected exactly 1 win (303) and 1 conflict (409), got codes=%v", codes)
	}
}
