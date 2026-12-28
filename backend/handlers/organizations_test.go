// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/orgs"
)

type stubTurnstile struct {
	allow bool
	err   error
}

func (s stubTurnstile) Verify(_ context.Context, _, _ string) (bool, error) {
	return s.allow, s.err
}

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
		{"toronto-test-club", "https://nam.swarmmap.example/map?org=toronto-test-club"},
		{"london-test-club", "https://eur.swarmmap.example/map?org=london-test-club"},
		{"sydney-test-club", "https://apj.swarmmap.example/map?org=sydney-test-club"},
	} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/c/"+tc.slug, nil))
		if rr.Code != http.StatusFound || rr.Header().Get("Location") != tc.want {
			t.Errorf("/c/%s: got %d -> %q, want 302 -> %q", tc.slug, rr.Code, rr.Header().Get("Location"), tc.want)
		}
	}

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/route_preview?lat=51.5074&lng=-0.1278&includeTest=true", nil))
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

	// Default public route_preview excludes IsTest clubs.
	rrPub := httptest.NewRecorder()
	mux.ServeHTTP(rrPub, httptest.NewRequest(http.MethodGet, "/api/route_preview?lat=51.5074&lng=-0.1278", nil))
	var resPub orgs.RoutingResult
	if err := json.NewDecoder(rrPub.Body).Decode(&resPub); err != nil {
		t.Fatal(err)
	}
	if !resPub.Uncovered || len(resPub.MatchedOrgIDs) != 0 {
		t.Errorf("expected test club to be hidden from default route_preview, got %+v", resPub)
	}

	// Public GET /api/organizations excludes IsTest clubs.
	mux.HandleFunc("GET /api/organizations", h.ListOrganizationsHandler)
	rrList := httptest.NewRecorder()
	mux.ServeHTTP(rrList, httptest.NewRequest(http.MethodGet, "/api/organizations", nil))
	var pubOrgs []models.Organization
	if err := json.NewDecoder(rrList.Body).Decode(&pubOrgs); err != nil {
		t.Fatal(err)
	}
	if len(pubOrgs) != 0 {
		t.Errorf("expected test clubs to be hidden from public /api/organizations, got %d", len(pubOrgs))
	}
}

func TestApplyOrganizationAndIntakeConfigAndPlatformStatus(t *testing.T) {
	orgStore := newMockOrgStore(nil)
	platStore := &mockPlatformStore{}
	signer, err := NewSessionSigner([]byte("0123456789abcdef0123456789abcdef"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}

	h := &Handlers{
		OrgStore:            orgStore,
		PlatformStore:       platStore,
		SessionSigner:       signer,
		PlatformAdminEmails: map[string]bool{"owner@example.com": true},
		TurnstileVerifier:   stubTurnstile{allow: false},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/organizations/apply", h.ApplyOrganizationHandler)
	mux.HandleFunc("GET /api/organizations/{slug}/intake_config", h.OrgIntakeConfigHandler)
	mux.Handle("POST /platform/orgs/status", h.RequirePlatformAdmin(h.VerifyCSRF(http.HandlerFunc(h.PlatformUpdateOrgStatusHandler))))

	validBody := `{"slug":"berlin-bees","name":"Berlin Bees","dataRegion":"eur","preferredCountry":"de","disableGlobalAI":true,"contactEmail":"club@example.org","lat":52.52,"lng":13.405,"radiusKm":30,"intakeConfig":{"safetyBanner":"Keep distance","enableHeightField":true}}`

	// Rejected by Turnstile -> 403
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewBufferString(validBody)))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Turnstile rejects, got %d", rr.Code)
	}

	// Allow Turnstile -> 201 pending
	h.TurnstileVerifier = stubTurnstile{allow: true}
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewBufferString(validBody)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", rr.Code, rr.Body.String())
	}

	// Duplicate slug -> 409
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewBufferString(validBody)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate slug, got %d", rr.Code)
	}

	// Invalid slug -> 400
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewBufferString(`{"slug":"BAD!","name":"X","dataRegion":"eur","contactEmail":"a@b.co","lat":0,"lng":0,"radiusKm":10}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid slug, got %d", rr.Code)
	}

	// Invalid preferredCountry -> 400
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewBufferString(`{"slug":"bad-country","name":"X","dataRegion":"eur","preferredCountry":"123","contactEmail":"a@b.co","lat":0,"lng":0,"radiusKm":10}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid preferredCountry, got %d", rr.Code)
	}

	// Unsafe website URL -> 400
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewBufferString(`{"slug":"bad-site-club","name":"X","preferredCountry":"GB","website":"javascript:alert(1)","contactEmail":"a@b.co","lat":51.5,"lng":-0.1,"radiusKm":20}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on javascript: website URL, got %d", rr.Code)
	}

	// Omitted dataRegion auto-resolves from preferredCountry and persists website + requestLocalHosting.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewBufferString(`{"slug":"oxford-apiaries","name":"Oxford Apiaries","preferredCountry":"GB","requestLocalHosting":true,"website":"https://oxford-bees.org","contactEmail":"coord@oxford-bees.org","lat":51.75,"lng":-1.25,"radiusKm":30}`)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 when dataRegion auto-resolved from GB, got %d (%s)", rr.Code, rr.Body.String())
	}
	var createdOrg models.Organization
	if err := json.NewDecoder(rr.Body).Decode(&createdOrg); err != nil {
		t.Fatal(err)
	}
	if createdOrg.DataRegion != "eur" || !createdOrg.RequestLocalHosting || createdOrg.Website != "https://oxford-bees.org" {
		t.Fatalf("unexpected auto-resolved org: %+v", createdOrg)
	}

	// Pending org intake_config -> 404
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/organizations/berlin-bees/intake_config", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for pending org intake_config, got %d", rr.Code)
	}

	// Verify org via /platform/orgs/status (Google OAuth + CSRF + audit reason)
	tok, err := signer.Sign(&models.Session{
		UserID:       "p-1",
		Username:     "owner@example.com",
		Role:         "site_admin",
		AuthProvider: "google",
		CSRFToken:    "csrf-ok",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Invalid status -> 400
	badReq := httptest.NewRequest(http.MethodPost, "/platform/orgs/status", bytes.NewBufferString("slug=berlin-bees&status=hacked&reason=test&csrf_token=csrf-ok"))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq.AddCookie(&http.Cookie{Name: "session", Value: tok})
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, badReq)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid status, got %d", rr.Code)
	}

	// Valid transition -> 303 + audit entry
	okReq := httptest.NewRequest(http.MethodPost, "/platform/orgs/status", bytes.NewBufferString("slug=berlin-bees&status=verified&reason=Checked+registration&csrf_token=csrf-ok"))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okReq.AddCookie(&http.Cookie{Name: "session", Value: tok})
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, okReq)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 for valid org verify, got %d (%s)", rr.Code, rr.Body.String())
	}
	if len(platStore.logs) != 1 || platStore.logs[0].Action != "update_org_status" {
		t.Fatalf("expected update_org_status audit log, got %+v", platStore.logs)
	}

	// Now intake_config returns 200 with banner
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/organizations/berlin-bees/intake_config", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for verified org intake_config, got %d", rr.Code)
	}
	var ic map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&ic); err != nil {
		t.Fatal(err)
	}
	if ic["slug"] != "berlin-bees" || ic["dataRegion"] != "eur" || ic["preferredCountry"] != "DE" || ic["disableGlobalAI"] != true {
		t.Fatalf("unexpected intake_config response: %+v", ic)
	}

	// GET /api/residency/countries exposes sorted ISO registry.
	mux.HandleFunc("GET /api/residency/countries", h.ListResidencyCountriesHandler)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/residency/countries", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for residency countries, got %d", rr.Code)
	}
	var specs []orgs.CountryRegionSpec
	if err := json.NewDecoder(rr.Body).Decode(&specs); err != nil {
		t.Fatal(err)
	}
	if len(specs) < 20 {
		t.Fatalf("expected populated residency registry, got %d", len(specs))
	}
}
