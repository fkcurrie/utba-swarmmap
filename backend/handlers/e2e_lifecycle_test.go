// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/orgs"
	"github.com/fkcurrie/utba-swarmmap/service"
	"github.com/fkcurrie/utba-swarmmap/store"
	"golang.org/x/crypto/bcrypt"
)

// e2eMemoryStore is a stateful in-memory implementation of store.DataStore
// backing the full Public -> Collector -> Collector Admin -> Site Admin lifecycle.
type e2eMemoryStore struct {
	mu       sync.Mutex
	swarms   map[string]models.SwarmReport
	users    map[string]models.User
	sessions map[string]models.Session
	visits   map[string]map[string]bool
	nextID   int
}

func newE2EMemoryStore() *e2eMemoryStore {
	return &e2eMemoryStore{
		swarms:   make(map[string]models.SwarmReport),
		users:    make(map[string]models.User),
		sessions: make(map[string]models.Session),
		visits:   make(map[string]map[string]bool),
	}
}

func (m *e2eMemoryStore) TrackVisit(_ context.Context, visitorID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	day := time.Now().UTC().Format("2006-01-02")
	if m.visits[day] == nil {
		m.visits[day] = make(map[string]bool)
	}
	m.visits[day][visitorID] = true
	return nil
}

func (m *e2eMemoryStore) GetVisitCounts(_ context.Context, _ int) (map[string]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]int, len(m.visits))
	for day, set := range m.visits {
		out[day] = len(set)
	}
	return out, nil
}

func (m *e2eMemoryStore) CreateSwarm(_ context.Context, swarm models.SwarmReport) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := swarm.ID
	if id == "" {
		m.nextID++
		id = fmt.Sprintf("sw-%d", m.nextID) // intentionally short to catch slice-bounds bugs
	}
	swarm.ID = id
	m.swarms[id] = swarm
	return nil
}

func (m *e2eMemoryStore) GetSwarmsBySessionID(_ context.Context, sessionID string) ([]models.SwarmReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []models.SwarmReport
	for _, s := range m.swarms {
		if s.ReporterSessionID == sessionID {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *e2eMemoryStore) GetSwarmByID(_ context.Context, id string) (*models.SwarmReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.swarms[id]
	if !ok {
		return nil, nil
	}
	cp := s
	return &cp, nil
}

func (m *e2eMemoryStore) GetAllSwarms(_ context.Context) ([]models.SwarmReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]models.SwarmReport, 0, len(m.swarms))
	for _, s := range m.swarms {
		out = append(out, s)
	}
	return out, nil
}

func (m *e2eMemoryStore) GetSwarmsByStatus(_ context.Context, status string) ([]models.SwarmReport, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []models.SwarmReport
	for _, s := range m.swarms {
		if s.Status == status {
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *e2eMemoryStore) applySwarmUpdates(s *models.SwarmReport, updates []firestore.Update) {
	for _, u := range updates {
		switch u.Path {
		case "status":
			s.Status, _ = u.Value.(string)
		case "assignedCollectorID":
			s.AssignedCollectorID, _ = u.Value.(string)
		case "assignedCollectorEmail":
			s.AssignedCollectorEmail, _ = u.Value.(string)
		case "beekeeperNotes":
			s.BeekeeperNotes, _ = u.Value.(string)
		case "lastUpdatedTimestamp":
			s.LastUpdatedTimestamp, _ = u.Value.(time.Time)
		case "reporterEmailVerified":
			s.ReporterEmailVerified, _ = u.Value.(bool)
		case "emailVerifyToken":
			s.EmailVerifyToken, _ = u.Value.(string)
		}
	}
}

func (m *e2eMemoryStore) UpdateSwarm(_ context.Context, id string, updates []firestore.Update) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.swarms[id]
	if !ok {
		return store.ErrNotFound
	}
	m.applySwarmUpdates(&s, updates)
	m.swarms[id] = s
	return nil
}

func (m *e2eMemoryStore) MutateSwarm(_ context.Context, id string, fn func(*models.SwarmReport) ([]firestore.Update, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.swarms[id]
	if !ok {
		return store.ErrNotFound
	}
	cp := s
	updates, err := fn(&cp)
	if err != nil {
		return err
	}
	m.applySwarmUpdates(&s, updates)
	m.swarms[id] = s
	return nil
}

func (m *e2eMemoryStore) DeleteSwarm(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.swarms, id)
	return nil
}

func (m *e2eMemoryStore) CreateUser(_ context.Context, user models.User) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	id := fmt.Sprintf("usr-%d", m.nextID)
	user.ID = id
	m.users[id] = user
	return id, nil
}

func (m *e2eMemoryStore) GetUserByEmail(_ context.Context, email string) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Email == email {
			cp := u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *e2eMemoryStore) GetUserByVerificationToken(_ context.Context, token string) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.VerificationToken == token {
			cp := u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *e2eMemoryStore) GetUserByResetToken(_ context.Context, token string) (*models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.ResetToken == token {
			cp := u
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *e2eMemoryStore) UpdateUserFields(_ context.Context, userID string, fields map[string]interface{}) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	if v, ok := fields["status"].(string); ok {
		u.Status = v
	}
	if v, ok := fields["role"].(string); ok {
		u.Role = v
	}
	if v, ok := fields["token_version"].(int); ok {
		u.TokenVersion = v
	}
	if v, ok := fields["reset_token"].(string); ok {
		u.ResetToken = v
	}
	if v, ok := fields["reset_token_expires_at"].(time.Time); ok {
		u.ResetTokenExpiresAt = v
	}
	if v, ok := fields["password_hash"].(string); ok {
		u.PasswordHash = v
	}
	if v, ok := fields["email_verified"].(bool); ok {
		u.EmailVerified = v
	}
	if v, ok := fields["verification_token"].(string); ok {
		u.VerificationToken = v
	}
	m.users[userID] = u
	return nil
}

func (m *e2eMemoryStore) UploadToGCS(_ context.Context, swarmID string, _ io.Reader, filename string) (string, error) {
	return fmt.Sprintf("https://storage.googleapis.com/test-bucket/%s/%s", swarmID, filename), nil
}

func (m *e2eMemoryStore) GetAllUsers(_ context.Context) ([]models.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]models.User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	return out, nil
}

func (m *e2eMemoryStore) UpdateUser(_ context.Context, userID string, updates []firestore.Update) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	for _, upd := range updates {
		switch upd.Path {
		case "status":
			u.Status, _ = upd.Value.(string)
		case "role":
			u.Role, _ = upd.Value.(string)
		case "emailVerified":
			u.EmailVerified, _ = upd.Value.(bool)
		case "token_version":
			u.TokenVersion, _ = upd.Value.(int)
		}
	}
	m.users[userID] = u
	return nil
}

func (m *e2eMemoryStore) DeleteUser(_ context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.users, userID)
	return nil
}

func (m *e2eMemoryStore) CreateSession(_ context.Context, session models.Session) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	id := fmt.Sprintf("sess-%d", m.nextID)
	m.sessions[id] = session
	return id, nil
}

func (m *e2eMemoryStore) GetSession(_ context.Context, token string) (*models.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[token]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := s
	return &cp, nil
}

func (m *e2eMemoryStore) DeleteSession(_ context.Context, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, token)
	return nil
}

func buildE2ETestServer(t *testing.T) (*http.ServeMux, *e2eMemoryStore, *mockOrgStore, *mockPlatformStore, *SessionSigner) {
	t.Helper()
	tmplPath := filepath.Join("..", "templates", "*.html")
	tmpls, err := template.ParseGlob(tmplPath)
	if err != nil {
		t.Fatalf("failed to parse templates: %v", err)
	}
	mem := newE2EMemoryStore()
	orgStore := newMockOrgStore(models.TestOrganizations())
	platStore := &mockPlatformStore{}
	signer, err := NewSessionSigner([]byte("0123456789abcdef0123456789abcdef"), nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	h := &Handlers{
		Store:               mem,
		SwarmService:        service.NewSwarmService(mem),
		OrgStore:            orgStore,
		PlatformStore:       platStore,
		SessionSigner:       signer,
		PlatformAdminEmails: map[string]bool{"owner@beeswarmmap.org": true},
		RegionHosts: map[string]string{
			"nam": "https://ca.beeswarmmap.org",
			"eur": "https://be.beeswarmmap.org",
			"apj": "https://sg.beeswarmmap.org",
		},
		Templates: tmpls,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.IndexHandler)
	mux.HandleFunc("GET /map", h.MapHandler)
	mux.HandleFunc("GET /c/{slug}", h.OrgSlugRedirectHandler)
	mux.HandleFunc("GET /api/organizations", h.ListOrganizationsHandler)
	mux.HandleFunc("POST /api/organizations/apply", h.ApplyOrganizationHandler)
	mux.HandleFunc("GET /api/organizations/{slug}/intake_config", h.OrgIntakeConfigHandler)
	mux.HandleFunc("GET /api/route_preview", h.RoutePreviewHandler)
	mux.HandleFunc("GET /api/residency/countries", h.ListResidencyCountriesHandler)
	mux.HandleFunc("GET /get_swarms", h.GetSwarmsHandler)
	mux.HandleFunc("POST /api/track_visit", h.TrackVisitHandler)
	mux.HandleFunc("POST /auth/register", h.UsernameRegisterHandler)
	mux.HandleFunc("POST /auth/login", h.UsernameLoginHandler)
	mux.HandleFunc("GET /auth/verify-email", h.VerifyEmailHandler)
	mux.HandleFunc("GET /auth/reset-password", h.ResetPasswordHandler)
	mux.HandleFunc("POST /auth/reset-password", h.ResetPasswordHandler)
	mux.HandleFunc("POST /prepare_swarm", h.PrepareSwarmHandler)
	mux.HandleFunc("POST /confirm_swarm", h.ConfirmSwarmHandler)
	mux.Handle("GET /api/visits", h.RequireAuth(h.RequireRole("site_admin", http.HandlerFunc(h.VisitsAPIHandler))))
	mux.Handle("GET /platform", h.RequirePlatformAdmin(http.HandlerFunc(h.PlatformConsoleHandler)))
	mux.Handle("POST /platform/config", h.RequirePlatformAdmin(h.VerifyCSRF(http.HandlerFunc(h.PlatformUpdateConfigHandler))))
	mux.Handle("POST /platform/orgs/status", h.RequirePlatformAdmin(h.VerifyCSRF(http.HandlerFunc(h.PlatformUpdateOrgStatusHandler))))
	mux.Handle("GET /dashboard", h.RequireAuth(http.HandlerFunc(h.DashboardHandler)))
	mux.Handle("GET /swarmlist", h.RequireAuth(http.HandlerFunc(h.SwarmListHandler)))
	mux.Handle("GET /collectorsmap", h.RequireAuth(http.HandlerFunc(h.CollectorsMapHandler)))
	mux.Handle("GET /admin", h.RequireAuth(h.RequireRole("site_admin", http.HandlerFunc(h.AdminHandler))))
	mux.Handle("GET /collector_admin", h.RequireAuth(h.RequireRole("collector_admin", http.HandlerFunc(h.CollectorAdminHandler))))
	mux.Handle("POST /admin/approve_user", h.RequireAuth(h.RequireRole("collector_admin", h.VerifyCSRF(http.HandlerFunc(h.ApproveUserHandler)))))
	mux.Handle("POST /admin/reject_user", h.RequireAuth(h.RequireRole("collector_admin", h.VerifyCSRF(http.HandlerFunc(h.RejectUserHandler)))))
	mux.Handle("POST /admin/delete_swarm", h.RequireAuth(h.RequireRole("site_admin", h.VerifyCSRF(http.HandlerFunc(h.DeleteSwarmHandler)))))
	mux.Handle("POST /admin/promote_user", h.RequireAuth(h.RequireRole("site_admin", h.VerifyCSRF(http.HandlerFunc(h.PromoteUserHandler)))))
	mux.Handle("POST /update_swarm_status", h.RequireAuth(h.RequireRole("collector", h.VerifyCSRF(http.HandlerFunc(h.UpdateSwarmStatusHandler)))))
	mux.Handle("POST /assign_swarm", h.RequireAuth(h.RequireRole("collector", h.VerifyCSRF(http.HandlerFunc(h.AssignSwarmHandler)))))
	mux.Handle("POST /claim_swarm", h.RequireAuth(h.RequireRole("collector", h.VerifyCSRF(http.HandlerFunc(h.ClaimSwarmHandler)))))
	mux.Handle("POST /unclaim_swarm", h.RequireAuth(h.RequireRole("collector", h.VerifyCSRF(http.HandlerFunc(h.UnclaimSwarmHandler)))))
	return mux, mem, orgStore, platStore, signer
}

func TestE2EFullMultiRoleLifecycleAndSouthAfricaOnboarding(t *testing.T) {
	mux, mem, _, platStore, signer := buildE2ETestServer(t)
	ctx := context.Background()

	// Seed approved collector_admin and site_admin.
	pwHash, err := bcrypt.GenerateFromPassword([]byte("SecretPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	clubAdminID, _ := mem.CreateUser(ctx, models.User{
		Email: "clubadmin@example.org", Name: "Club Admin", Role: "collector_admin", Status: "approved",
		PasswordHash: string(pwHash), EmailVerified: true, CreatedAt: time.Now(),
	})
	siteAdminID, _ := mem.CreateUser(ctx, models.User{
		Email: "siteadmin@example.org", Name: "Site Admin", Role: "site_admin", Status: "approved",
		PasswordHash: string(pwHash), EmailVerified: true, CreatedAt: time.Now(),
	})

	signCookie := func(userID, email, role, provider, csrf string) *http.Cookie {
		tok, signErr := signer.Sign(&models.Session{
			UserID: userID, Username: email, Role: role, AuthProvider: provider, CSRFToken: csrf,
		})
		if signErr != nil {
			t.Fatal(signErr)
		}
		return &http.Cookie{Name: "session", Value: tok}
	}

	// =========================================================================
	// 1. PUBLIC USER: Landing, Map, TrackVisit, PrepareSwarm, ConfirmSwarm
	// =========================================================================
	for _, route := range []string{"/", "/map"} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, route, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("public GET %s: expected 200, got %d", route, rr.Code)
		}
	}

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/track_visit", bytes.NewBufferString(`{"visitorId":"pub-visitor-1"}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/track_visit: got %d (%s)", rr.Code, rr.Body.String())
	}

	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("description", "Large honeybee swarm on oak branch")
	_ = mw.WriteField("latitude", "43.6532")
	_ = mw.WriteField("longitude", "-79.3832")
	_ = mw.WriteField("intersection", "Queen St & Yonge St")
	_ = mw.Close()
	prepReq := httptest.NewRequest(http.MethodPost, "/prepare_swarm", &mpBuf)
	prepReq.Header.Set("Content-Type", mw.FormDataContentType())
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, prepReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /prepare_swarm: got %d (%s)", rr.Code, rr.Body.String())
	}
	var prepResp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&prepResp); err != nil {
		t.Fatal(err)
	}
	refID, _ := prepResp["referenceID"].(string)
	if refID == "" {
		t.Fatalf("prepare_swarm missing referenceID: %+v", prepResp)
	}

	// Confirm swarm with OPTIONAL email omitted.
	confirmForm := url.Values{
		"referenceID":   {refID},
		"description":   {"Large honeybee swarm on oak branch"},
		"latitude":      {"43.6532"},
		"longitude":     {"-79.3832"},
		"intersection":  {"Queen St & Yonge St"},
		"reporterName":  {"Jane Public"},
		"reporterPhone": {"4165552101"},
	}
	confReq := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(confirmForm.Encode()))
	confReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confReq.AddCookie(&http.Cookie{Name: "reporter_session", Value: "pub-visitor-1"})
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, confReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /confirm_swarm (no email): got %d (%s)", rr.Code, rr.Body.String())
	}

	// Also insert a short-ID swarm (< 8 chars) to verify admin.html won't panic on slice bounds.
	shortSwarmID := "sw-1"
	_ = mem.CreateSwarm(ctx, models.SwarmReport{
		ID: shortSwarmID, NearestIntersection: "Short ID Corner", Status: "Reported", ReportedTimestamp: time.Now(),
	})

	// =========================================================================
	// 2. COLLECTOR: Register -> Club Admin Approves -> Claim -> Status -> Unclaim
	// =========================================================================
	regForm := url.Values{
		"email":            {"collector@example.org"},
		"password":         {"CollectorPass123!"},
		"name":             {"Sam Collector"},
		"phone":            {"4165550122"},
		"location":         {"Toronto"},
		"experience_years": {"5"},
		"equipment":        {"Smoker, nuc box"},
		"competency_notes": {"5 years urban rescues"},
	}
	regReq := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(regForm.Encode()))
	regReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, regReq)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Application Submitted") {
		t.Fatalf("collector register failed: %d", rr.Code)
	}
	pendingUser, _ := mem.GetUserByEmail(ctx, "collector@example.org")
	if pendingUser == nil || pendingUser.Status != "pending" {
		t.Fatalf("expected pending collector user, got %+v", pendingUser)
	}

	// Verify invalid email rejected and case-insensitive duplicate rejected.
	badEmailReq := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(url.Values{"email": {"not-an-email"}, "password": {"CollectorPass123!"}}.Encode()))
	badEmailReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, badEmailReq)
	if !strings.Contains(rr.Body.String(), "valid email") {
		t.Fatalf("expected invalid email rejection on register")
	}

	dupEmailReq := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(url.Values{"email": {"COLLECTOR@EXAMPLE.ORG"}, "password": {"CollectorPass123!"}}.Encode()))
	dupEmailReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, dupEmailReq)
	if strings.Contains(rr.Body.String(), "already exists") || !strings.Contains(rr.Body.String(), "Application Submitted") {
		t.Fatalf("expected non-enumerating generic confirmation on duplicate register, got: %s", rr.Body.String())
	}
	usersAfterDup, _ := mem.GetAllUsers(ctx)
	countCol := 0
	for _, u := range usersAfterDup {
		if u.Email == "collector@example.org" {
			countCol++
		}
	}
	if countCol != 1 {
		t.Fatalf("expected duplicate case-insensitive email not to create second user, got %d", countCol)
	}

	// Site admin cannot promote an unapproved pending user.
	siteCookieEarly := signCookie(siteAdminID, "siteadmin@example.org", "site_admin", "password", "csrf-site")
	promPending := httptest.NewRequest(http.MethodPost, "/admin/promote_user", strings.NewReader(url.Values{"userID": {pendingUser.ID}, "role": {"site_admin"}, "csrf_token": {"csrf-site"}}.Encode()))
	promPending.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	promPending.AddCookie(siteCookieEarly)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, promPending)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 promoting pending user, got %d", rr.Code)
	}

	// Club admin checks /collector_admin and approves pending collector (CSRF enforced).
	clubCookie := signCookie(clubAdminID, "clubadmin@example.org", "collector_admin", "password", "csrf-club")
	caGet := httptest.NewRequest(http.MethodGet, "/collector_admin", nil)
	caGet.AddCookie(clubCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, caGet)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Sam Collector") {
		t.Fatalf("GET /collector_admin failed: %d", rr.Code)
	}

	// Missing CSRF on approve must return 403.
	noCSRF := httptest.NewRequest(http.MethodPost, "/admin/approve_user", strings.NewReader("userID="+pendingUser.ID))
	noCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noCSRF.AddCookie(clubCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, noCSRF)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing CSRF for approve_user, got %d", rr.Code)
	}

	// Valid CSRF approves collector and redirects to /collector_admin.
	approveReq := httptest.NewRequest(http.MethodPost, "/admin/approve_user", strings.NewReader(url.Values{"userID": {pendingUser.ID}, "csrf_token": {"csrf-club"}}.Encode()))
	approveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	approveReq.AddCookie(clubCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, approveReq)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/collector_admin" {
		t.Fatalf("approve_user failed: %d -> %q", rr.Code, rr.Header().Get("Location"))
	}

	// Collector views dashboard, swarmlist, collectorsmap, claims swarm, updates status w/ charset=utf-8 & notes.
	colCookie := signCookie(pendingUser.ID, pendingUser.Email, "collector", "password", "csrf-col")
	for _, route := range []string{"/dashboard", "/swarmlist", "/collectorsmap"} {
		r := httptest.NewRequest(http.MethodGet, route, nil)
		r.AddCookie(colCookie)
		rr = httptest.NewRecorder()
		mux.ServeHTTP(rr, r)
		if rr.Code != http.StatusOK {
			t.Fatalf("collector GET %s failed: %d", route, rr.Code)
		}
	}

	// RBAC: collector denied admin/club-admin/platform/visits.
	for _, route := range []string{"/admin", "/collector_admin", "/platform", "/api/visits"} {
		r := httptest.NewRequest(http.MethodGet, route, nil)
		r.AddCookie(colCookie)
		rr = httptest.NewRecorder()
		mux.ServeHTTP(rr, r)
		if rr.Code != http.StatusForbidden && rr.Code != http.StatusSeeOther {
			t.Errorf("collector GET %s: expected 403/303, got %d", route, rr.Code)
		}
	}

	// Club admin dispatches the confirmed swarm to Sam Collector, then unassigns so self-claim is also verified.
	dispatchReq := httptest.NewRequest(http.MethodPost, "/assign_swarm", strings.NewReader(url.Values{
		"swarmID":     {refID},
		"action":      {"assign"},
		"collectorID": {pendingUser.ID},
		"csrf_token":  {"csrf-club"},
	}.Encode()))
	dispatchReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	dispatchReq.AddCookie(clubCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, dispatchReq)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("club admin dispatch failed: %d (%s)", rr.Code, rr.Body.String())
	}
	if dispatched, _ := mem.GetSwarmByID(ctx, refID); dispatched == nil || dispatched.AssignedCollectorID != pendingUser.ID || dispatched.Status != "Claimed" {
		t.Fatalf("expected swarm dispatched to %s with status Claimed, got %+v", pendingUser.ID, dispatched)
	}
	unassignAdminReq := httptest.NewRequest(http.MethodPost, "/assign_swarm", strings.NewReader(url.Values{
		"swarmID":    {refID},
		"action":     {"unassign"},
		"csrf_token": {"csrf-club"},
	}.Encode()))
	unassignAdminReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unassignAdminReq.AddCookie(clubCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, unassignAdminReq)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("club admin unassign failed: %d (%s)", rr.Code, rr.Body.String())
	}

	// Claim confirmed swarm.
	claimReq := httptest.NewRequest(http.MethodPost, "/claim_swarm", strings.NewReader(url.Values{"swarmID": {refID}, "csrf_token": {"csrf-col"}}.Encode()))
	claimReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	claimReq.AddCookie(colCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, claimReq)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("claim_swarm failed: %d (%s)", rr.Code, rr.Body.String())
	}

	// Update swarm status via JSON with charset=utf-8 AND beekeeperNotes.
	updReq := httptest.NewRequest(http.MethodPost, "/update_swarm_status", bytes.NewBufferString(fmt.Sprintf(`{"id":%q,"status":"Captured","beekeeperNotes":"Safely boxed queen"}`, refID)))
	updReq.Header.Set("Content-Type", "application/json; charset=utf-8")
	updReq.Header.Set("X-CSRF-Token", "csrf-col")
	updReq.AddCookie(colCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, updReq)
	if rr.Code != http.StatusOK {
		t.Errorf("update_swarm_status (application/json; charset=utf-8): expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}
	if updated, _ := mem.GetSwarmByID(ctx, refID); updated != nil && updated.BeekeeperNotes != "Safely boxed queen" {
		t.Errorf("beekeeperNotes not persisted: got %q", updated.BeekeeperNotes)
	}

	// =========================================================================
	// 3. CLUB ADMIN RBAC + ADMIN UNCLAIM + SITE ADMIN CHECKS
	// =========================================================================
	// Club admin cannot delete swarms, promote users, view /admin, or reject site_admin.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/admin", ""},
		{http.MethodGet, "/api/visits", ""},
		{http.MethodPost, "/admin/delete_swarm", url.Values{"swarmID": {refID}, "csrf_token": {"csrf-club"}}.Encode()},
		{http.MethodPost, "/admin/promote_user", url.Values{"userID": {pendingUser.ID}, "role": {"site_admin"}, "csrf_token": {"csrf-club"}}.Encode()},
		{http.MethodPost, "/admin/reject_user", url.Values{"userID": {siteAdminID}, "csrf_token": {"csrf-club"}}.Encode()},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.method == http.MethodPost {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		r.AddCookie(clubCookie)
		rr = httptest.NewRecorder()
		mux.ServeHTTP(rr, r)
		if rr.Code != http.StatusForbidden {
			t.Errorf("club_admin %s %s: expected 403, got %d", tc.method, tc.path, rr.Code)
		}
	}

	// Club admin CAN unclaim another collector's swarm.
	unclaimReq := httptest.NewRequest(http.MethodPost, "/unclaim_swarm", strings.NewReader(url.Values{"swarmID": {refID}, "csrf_token": {"csrf-club"}}.Encode()))
	unclaimReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	unclaimReq.AddCookie(clubCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, unclaimReq)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("club_admin unclaim_swarm failed: %d", rr.Code)
	}

	// Site admin loads /admin (must NOT panic on shortSwarmID len < 8!), visits API, promotes user, deletes swarm.
	siteCookie := signCookie(siteAdminID, "siteadmin@example.org", "site_admin", "password", "csrf-site")
	adminGet := httptest.NewRequest(http.MethodGet, "/admin", nil)
	adminGet.AddCookie(siteCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, adminGet)
	if rr.Code != http.StatusOK {
		t.Errorf("site_admin GET /admin failed (short swarm ID=%q): %d", shortSwarmID, rr.Code)
	}

	visitsReq := httptest.NewRequest(http.MethodGet, "/api/visits?range=7d", nil)
	visitsReq.AddCookie(siteCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, visitsReq)
	if rr.Code != http.StatusOK {
		t.Fatalf("site_admin GET /api/visits failed: %d", rr.Code)
	}

	// Promote approved collector -> collector_admin.
	promReq := httptest.NewRequest(http.MethodPost, "/admin/promote_user", strings.NewReader(url.Values{"userID": {pendingUser.ID}, "role": {"collector_admin"}, "csrf_token": {"csrf-site"}}.Encode()))
	promReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	promReq.AddCookie(siteCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, promReq)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("site_admin promote_user failed: %d", rr.Code)
	}

	// Delete swarm.
	delReq := httptest.NewRequest(http.MethodPost, "/admin/delete_swarm", strings.NewReader(url.Values{"swarmID": {shortSwarmID}, "csrf_token": {"csrf-site"}}.Encode()))
	delReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	delReq.AddCookie(siteCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, delReq)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("site_admin delete_swarm failed: %d", rr.Code)
	}

	// =========================================================================
	// 4. SOUTH AFRICA (ZA) NEW CLUB ONBOARDING -> /platform -> REDIRECT
	// =========================================================================
	zaSpec, ok := orgs.ResolveCountryResidency("ZA")
	if !ok || zaSpec.GCPRegion != "africa-south1" || zaSpec.DomainMethod() != "firebase-hosting" || zaSpec.FallbackPod != "eur" {
		t.Fatalf("unexpected ZA residency spec: %+v", zaSpec)
	}

	zaApply := `{"slug":"joburg-bees","name":"Johannesburg Beekeepers Association","dataRegion":"eur","preferredCountry":"ZA","disableGlobalAI":true,"contactEmail":"info@joburgbees.org.za","lat":-26.2041,"lng":28.0473,"radiusKm":60,"timezone":"Africa/Johannesburg","locale":"en-ZA"}`
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewBufferString(zaApply)))
	if rr.Code != http.StatusCreated {
		t.Fatalf("ZA org apply failed: %d (%s)", rr.Code, rr.Body.String())
	}
	var zaResp struct {
		Slug              string                 `json:"slug"`
		ResolvedResidency orgs.CountryRegionSpec `json:"resolvedResidency"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &zaResp); err != nil {
		t.Fatal(err)
	}
	if zaResp.ResolvedResidency.GCPRegion != "africa-south1" || zaResp.ResolvedResidency.FallbackPod != "eur" || zaResp.ResolvedResidency.DomainMethod() != "firebase-hosting" {
		t.Fatalf("ZA apply missing resolvedResidency: %+v", zaResp)
	}

	// Pending ZA club must NOT appear in public /api/organizations yet.
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/organizations", nil))
	if strings.Contains(rr.Body.String(), "joburg-bees") {
		t.Fatalf("pending ZA club leaked onto public /api/organizations")
	}

	// Platform admin verifies ZA club in /platform and checks audit log + badge rendering.
	platCookie := signCookie("plat-1", "owner@beeswarmmap.org", "site_admin", "google", "csrf-plat")
	platGet := httptest.NewRequest(http.MethodGet, "/platform", nil)
	platGet.AddCookie(platCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, platGet)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "joburg-bees") || !strings.Contains(rr.Body.String(), "no-global-ai") || !strings.Contains(rr.Body.String(), "africa-south1, firebase") {
		t.Fatalf("GET /platform missing ZA badges/residency: %d", rr.Code)
	}

	platPost := httptest.NewRequest(http.MethodPost, "/platform/orgs/status", strings.NewReader(url.Values{
		"slug": {"joburg-bees"}, "status": {"verified"}, "reason": {"Verified SA club; queued africa-south1 pod"}, "csrf_token": {"csrf-plat"},
	}.Encode()))
	platPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	platPost.AddCookie(platCookie)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, platPost)
	if rr.Code != http.StatusSeeOther || len(platStore.logs) != 1 {
		t.Fatalf("platform verify ZA club failed: %d logs=%d", rr.Code, len(platStore.logs))
	}

	// Now /c/joburg-bees routes to fallback pod (eur -> be.beeswarmmap.org) and /api/route_preview matches Johannesburg!
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/c/joburg-bees", nil))
	if rr.Code != http.StatusFound || rr.Header().Get("Location") != "https://be.beeswarmmap.org/map?org=joburg-bees" {
		t.Fatalf("ZA slug redirect mismatch: %d -> %q", rr.Code, rr.Header().Get("Location"))
	}
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/route_preview?lat=-26.2041&lng=28.0473", nil))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"dataRegion":"eur"`) {
		t.Fatalf("ZA route_preview failed: %d (%s)", rr.Code, rr.Body.String())
	}
}
