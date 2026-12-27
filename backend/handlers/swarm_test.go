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
)

func TestValidateCoordinates(t *testing.T) {
	tests := []struct {
		name    string
		lat     string
		lon     string
		wantErr bool
	}{
		{"Valid coordinates", "43.6532", "-79.3832", false},
		{"Invalid latitude", "100.0", "-79.3832", true},
		{"Invalid longitude", "43.6532", "200.0", true},
		{"Non-numeric latitude", "abc", "-79.3832", true},
		{"Non-numeric longitude", "43.6532", "def", true},
		{"Empty latitude", "", "-79.3832", true},
		{"Boundary latitude North", "90.0", "0.0", false},
		{"Boundary latitude South", "-90.0", "0.0", false},
		{"Boundary longitude East", "0.0", "180.0", false},
		{"Boundary longitude West", "0.0", "-180.0", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := validateCoordinates(tt.lat, tt.lon)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateCoordinates() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSwarmMutations_OwnershipAndValidation(t *testing.T) {
	mockStore := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: "swarm-1", Status: "Claimed", AssignedCollectorID: "collector-a"},
			{ID: "swarm-2", Status: "Reported"},
		},
	}
	h := &Handlers{Store: mockStore}
	colB := &models.Session{UserID: "collector-b", Username: "b@example.com", Role: "collector"}
	colA := &models.Session{UserID: "collector-a", Username: "a@example.com", Role: "collector"}
	admin := &models.Session{UserID: "admin-1", Username: "admin@example.com", Role: "site_admin"}

	// Invalid status rejected.
	req := httptest.NewRequest(http.MethodPost, "/update_swarm_status", strings.NewReader(`{"id":"swarm-1","status":"Arbitrary"}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, colA))
	rr := httptest.NewRecorder()
	h.UpdateSwarmStatusHandler(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Errorf("invalid status: expected 400, got %d", rr.Code)
	}

	// collector-b cannot update or unclaim collector-a's swarm.
	req2 := httptest.NewRequest(http.MethodPost, "/update_swarm_status", strings.NewReader(`{"id":"swarm-1","status":"Captured"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2 = req2.WithContext(context.WithValue(req2.Context(), SessionContextKey, colB))
	rr2 := httptest.NewRecorder()
	h.UpdateSwarmStatusHandler(rr2, req2)
	if rr2.Code != http.StatusForbidden {
		t.Errorf("cross-collector update: expected 403, got %d", rr2.Code)
	}

	unclaimForm := url.Values{"swarmID": {"swarm-1"}}
	req3 := httptest.NewRequest(http.MethodPost, "/unclaim_swarm", strings.NewReader(unclaimForm.Encode()))
	req3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req3 = req3.WithContext(context.WithValue(req3.Context(), SessionContextKey, colB))
	rr3 := httptest.NewRecorder()
	h.UnclaimSwarmHandler(rr3, req3)
	if rr3.Code != http.StatusForbidden {
		t.Errorf("cross-collector unclaim: expected 403, got %d", rr3.Code)
	}

	// collector-b cannot steal collector-a's claimed swarm.
	claimForm := url.Values{"swarmID": {"swarm-1"}}
	req4 := httptest.NewRequest(http.MethodPost, "/claim_swarm", strings.NewReader(claimForm.Encode()))
	req4.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req4 = req4.WithContext(context.WithValue(req4.Context(), SessionContextKey, colB))
	rr4 := httptest.NewRecorder()
	h.ClaimSwarmHandler(rr4, req4)
	if rr4.Code != http.StatusConflict {
		t.Errorf("steal claimed swarm: expected 409, got %d", rr4.Code)
	}

	// Invalid action in AssignSwarmHandler rejected.
	badAction := url.Values{"swarmID": {"swarm-2"}, "action": {"bogus"}}
	req5 := httptest.NewRequest(http.MethodPost, "/assign_swarm", strings.NewReader(badAction.Encode()))
	req5.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req5 = req5.WithContext(context.WithValue(req5.Context(), SessionContextKey, colB))
	rr5 := httptest.NewRecorder()
	h.AssignSwarmHandler(rr5, req5)
	if rr5.Code != http.StatusBadRequest {
		t.Errorf("invalid assign action: expected 400, got %d", rr5.Code)
	}

	// Admin can update any swarm status.
	req6 := httptest.NewRequest(http.MethodPost, "/update_swarm_status", strings.NewReader(`{"id":"swarm-1","status":"Captured"}`))
	req6.Header.Set("Content-Type", "application/json")
	req6 = req6.WithContext(context.WithValue(req6.Context(), SessionContextKey, admin))
	rr6 := httptest.NewRecorder()
	h.UpdateSwarmStatusHandler(rr6, req6)
	if rr6.Code != http.StatusOK {
		t.Errorf("admin update: expected 200, got %d", rr6.Code)
	}
}
