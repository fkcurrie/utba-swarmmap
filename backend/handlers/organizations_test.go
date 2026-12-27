// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/orgs"
)

type mockOrgStore struct {
	orgs map[string]models.Organization
}

func newMockOrgStore(items []models.Organization) *mockOrgStore {
	m := &mockOrgStore{orgs: make(map[string]models.Organization, len(items))}
	for _, o := range items {
		m.orgs[o.ID] = o
	}
	return m
}

func (m *mockOrgStore) UpsertOrganization(_ context.Context, org models.Organization) error {
	m.orgs[org.ID] = org
	return nil
}

func (m *mockOrgStore) GetOrganizationBySlug(_ context.Context, slug string) (*models.Organization, error) {
	for _, o := range m.orgs {
		if o.Slug == slug {
			cp := o
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *mockOrgStore) ListOrganizations(_ context.Context) ([]models.Organization, error) {
	out := make([]models.Organization, 0, len(m.orgs))
	for _, o := range m.orgs {
		out = append(out, o)
	}
	return out, nil
}

func TestOrgSlugRedirectAndRoutePreview(t *testing.T) {
	h := &Handlers{
		OrgStore: newMockOrgStore(models.TestOrganizations()),
		RegionHosts: map[string]string{
			"nam": "https://nam.swarmmap.example",
			"eur": "https://eur.swarmmap.example",
			"apj": "https://apj.swarmmap.example",
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /c/{slug}", h.OrgSlugRedirectHandler)
	mux.HandleFunc("GET /api/route_preview", h.RoutePreviewHandler)

	for _, tc := range []struct {
		slug string
		want string
	}{
		{"toronto-test-club", "https://nam.swarmmap.example/?org=toronto-test-club"},
		{"london-test-club", "https://eur.swarmmap.example/?org=london-test-club"},
		{"sydney-test-club", "https://apj.swarmmap.example/?org=sydney-test-club"},
	} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/c/"+tc.slug, nil))
		if rr.Code != http.StatusFound || rr.Header().Get("Location") != tc.want {
			t.Errorf("/c/%s: got %d -> %q, want 302 -> %q", tc.slug, rr.Code, rr.Header().Get("Location"), tc.want)
		}
	}

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/route_preview?lat=51.5074&lng=-0.1278", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("route_preview returned %d", rr.Code)
	}
	var res orgs.RoutingResult
	if err := json.NewDecoder(rr.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if res.DataRegion != "eur" || len(res.MatchedOrgIDs) != 1 || res.MatchedOrgIDs[0] != "org-test-eur-london" {
		t.Errorf("unexpected route_preview result: %+v", res)
	}
}
