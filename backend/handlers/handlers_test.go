// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/service"
	"github.com/fkcurrie/utba-swarmmap/store"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// MockStore is a mock implementation of the Storer interface for testing.
type MockStore struct {
	Swarms      []models.SwarmReport
	Users       []models.User
	Sessions    map[string]models.Session
	ReturnError bool
}

func (m *MockStore) GetUserByEmail(_ context.Context, email string) (*models.User, error) {
	if m.ReturnError {
		return nil, http.ErrHandlerTimeout
	}
	for _, user := range m.Users {
		if user.Email == email {
			return &user, nil
		}
	}
	return nil, nil // Not found
}

func (m *MockStore) GetUserByVerificationToken(_ context.Context, token string) (*models.User, error) {
	if m.ReturnError {
		return nil, http.ErrHandlerTimeout
	}
	for _, user := range m.Users {
		if user.VerificationToken == token {
			return &user, nil
		}
	}
	return nil, nil
}

func (m *MockStore) GetUserByResetToken(_ context.Context, token string) (*models.User, error) {
	if m.ReturnError {
		return nil, http.ErrHandlerTimeout
	}
	for _, user := range m.Users {
		if user.ResetToken == token {
			return &user, nil
		}
	}
	return nil, nil
}

func (m *MockStore) UpdateUserFields(_ context.Context, userID string, fields map[string]interface{}) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	for i, user := range m.Users {
		if user.ID == userID {
			for k, v := range fields {
				switch k {
				case "email_verified":
					m.Users[i].EmailVerified = v.(bool)
				case "verification_token":
					m.Users[i].VerificationToken = v.(string)
				case "password_hash":
					m.Users[i].PasswordHash = v.(string)
				case "reset_token":
					m.Users[i].ResetToken = v.(string)
				case "reset_token_expires_at":
					m.Users[i].ResetTokenExpiresAt = v.(time.Time)
				}
			}
			return nil
		}
	}
	return nil
}

func (m *MockStore) CreateUser(_ context.Context, user models.User) (string, error) {
	if m.ReturnError {
		return "", http.ErrHandlerTimeout
	}
	user.ID = "new-user-id"
	m.Users = append(m.Users, user)
	return user.ID, nil
}

func (m *MockStore) GetSession(_ context.Context, sessionID string) (*models.Session, error) {
	if m.ReturnError {
		return nil, http.ErrHandlerTimeout
	}
	session, ok := m.Sessions[sessionID]
	if !ok {
		return nil, nil // Not found
	}
	return &session, nil
}

func (m *MockStore) CreateSession(_ context.Context, session models.Session) (string, error) {
	if m.ReturnError {
		return "", http.ErrHandlerTimeout
	}
	if m.Sessions == nil {
		m.Sessions = make(map[string]models.Session)
	}
	sessionID := "new-session-id"
	m.Sessions[sessionID] = session
	return sessionID, nil
}

func (m *MockStore) DeleteSession(_ context.Context, sessionID string) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	delete(m.Sessions, sessionID)
	return nil
}

func (m *MockStore) CreateSwarm(_ context.Context, swarm models.SwarmReport) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	for _, existing := range m.Swarms {
		if existing.ID == swarm.ID {
			return store.ErrAlreadyExists
		}
	}
	m.Swarms = append(m.Swarms, swarm)
	return nil
}

func (m *MockStore) DeleteSwarm(_ context.Context, swarmID string) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	for i, swarm := range m.Swarms {
		if swarm.ID == swarmID {
			m.Swarms = append(m.Swarms[:i], m.Swarms[i+1:]...)
			return nil
		}
	}
	return nil // Swarm not found
}

func (m *MockStore) DeleteUser(_ context.Context, userID string) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	for i, user := range m.Users {
		if user.ID == userID {
			m.Users = append(m.Users[:i], m.Users[i+1:]...)
			return nil
		}
	}
	return nil // User not found
}

func (m *MockStore) MutateSwarm(_ context.Context, swarmID string, fn func(current *models.SwarmReport) ([]firestore.Update, error)) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	for i := range m.Swarms {
		if m.Swarms[i].ID == swarmID {
			current := m.Swarms[i]
			updates, err := fn(&current)
			if err != nil {
				return err
			}
			for _, update := range updates {
				switch update.Path {
				case "status":
					m.Swarms[i].Status = update.Value.(string)
				case "assignedCollectorID":
					m.Swarms[i].AssignedCollectorID = update.Value.(string)
				case "assignedCollectorEmail":
					m.Swarms[i].AssignedCollectorEmail = update.Value.(string)
				}
			}
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *MockStore) UpdateSwarm(_ context.Context, swarmID string, updates []firestore.Update) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	for i, swarm := range m.Swarms {
		if swarm.ID == swarmID {
			for _, update := range updates {
				if update.Path == "status" {
					m.Swarms[i].Status = update.Value.(string)
				}
				if update.Path == "assignedCollectorID" {
					m.Swarms[i].AssignedCollectorID = update.Value.(string)
				}
				if update.Path == "assignedCollectorEmail" {
					m.Swarms[i].AssignedCollectorEmail = update.Value.(string)
				}
			}
			return nil
		}
	}
	return nil // Swarm not found
}

func (m *MockStore) UpdateUser(_ context.Context, userID string, updates []firestore.Update) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	for i, user := range m.Users {
		if user.ID == userID {
			for _, update := range updates {
				if update.Path == "status" {
					m.Users[i].Status = update.Value.(string)
				}
				if update.Path == "role" {
					m.Users[i].Role = update.Value.(string)
				}
			}
			return nil
		}
	}
	return nil // User not found
}

func (m *MockStore) UploadToGCS(_ context.Context, swarmID string, _ io.Reader, filename string) (string, error) {
	if m.ReturnError {
		return "", http.ErrHandlerTimeout
	}
	return "https://storage.googleapis.com/test-bucket/" + swarmID + "/" + filename, nil
}

func (m *MockStore) TrackVisit(_ context.Context, _ string) error {
	if m.ReturnError {
		return http.ErrHandlerTimeout
	}
	return nil
}

func (m *MockStore) GetVisitCounts(_ context.Context, _ int) (map[string]int, error) {
	if m.ReturnError {
		return nil, http.ErrHandlerTimeout
	}
	return map[string]int{"2026-04-04": 1}, nil
}

func (m *MockStore) GetAllUsers(_ context.Context) ([]models.User, error) {
	if m.ReturnError {
		return nil, http.ErrHandlerTimeout
	}
	return m.Users, nil
}

func (m *MockStore) GetAllSwarms(_ context.Context) ([]models.SwarmReport, error) {
	if m.ReturnError {
		return nil, http.ErrHandlerTimeout // Simulate a database error
	}
	return m.Swarms, nil
}

func (m *MockStore) GetSwarmsBySessionID(_ context.Context, sessionID string) ([]models.SwarmReport, error) {
	if m.ReturnError {
		return nil, http.ErrHandlerTimeout
	}
	var userSwarms []models.SwarmReport
	for _, swarm := range m.Swarms {
		if swarm.ReporterSessionID == sessionID {
			userSwarms = append(userSwarms, swarm)
		}
	}
	return userSwarms, nil
}

// MockSwarmService is a mock implementation of the SwarmService interface for testing.
type MockSwarmService struct {
	GetSwarmsFunc func(ctx context.Context, sessionID string, user *models.Session) ([]models.SwarmReport, error)
}

func (m *MockSwarmService) GetSwarms(ctx context.Context, sessionID string, user *models.Session) ([]models.SwarmReport, error) {
	if m.GetSwarmsFunc != nil {
		return m.GetSwarmsFunc(ctx, sessionID, user)
	}
	return nil, nil
}

func TestGetSwarmsHandler_WithSwarms(t *testing.T) {
	// Prepare a mock store with some data
	mockSwarms := []models.SwarmReport{
		{ID: "1", Description: "Swarm 1", Status: "Reported", ReportedTimestamp: time.Now()},
		{ID: "2", Description: "Swarm 2", Status: "Captured", ReportedTimestamp: time.Now().Add(-25 * time.Hour)},
		{ID: "3", Description: "Swarm 3", Status: "Reported", ReportedTimestamp: time.Now().Add(-25 * time.Hour)},
	}
	mockStore := &MockStore{
		Swarms: mockSwarms,
		Sessions: map[string]models.Session{
			"collector-session": {
				UserID:    "collector-123",
				Role:      "collector",
				ExpiresAt: time.Now().Add(1 * time.Hour),
			},
		},
	}

	// Initialize handlers with the mock store and swarm service
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/get_swarms", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "session", Value: "collector-session"})

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.GetSwarmsHandler)
	handler.ServeHTTP(rr, req)

	// Check status code and content type
	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}
	if ctype := rr.Header().Get("Content-Type"); ctype != "application/json" {
		t.Errorf("handler returned wrong content type: got %v want %v", ctype, "application/json")
	}

	// Check the response body
	var returnedSwarms []models.SwarmReport
	if err := json.NewDecoder(rr.Body).Decode(&returnedSwarms); err != nil {
		t.Fatalf("could not decode response body: %v", err)
	}

	if len(returnedSwarms) != 3 {
		t.Errorf("handler returned wrong number of swarms: got %d want %d", len(returnedSwarms), 3)
	}

	// Check the dynamic DisplayStatus logic
	if returnedSwarms[0].DisplayStatus != "Reported" {
		t.Errorf("expected DisplayStatus to be 'Reported', got '%s'", returnedSwarms[0].DisplayStatus)
	}
	if returnedSwarms[1].DisplayStatus != "Captured" {
		t.Errorf("expected DisplayStatus to be 'Captured', got '%s'", returnedSwarms[1].DisplayStatus)
	}
	if returnedSwarms[2].DisplayStatus != "Archived" {
		t.Errorf("expected DisplayStatus to be 'Archived', got '%s'", returnedSwarms[2].DisplayStatus)
	}
}

func TestGetSwarmsHandler_PublicRestriction(t *testing.T) {
	// Prepare a mock store with some data
	mockSwarms := []models.SwarmReport{
		{ID: "1", Description: "Swarm 1", Status: "Reported", ReportedTimestamp: time.Now()},
	}
	mockStore := &MockStore{Swarms: mockSwarms}

	// Initialize handlers with the mock store and swarm service
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	// Request WITHOUT session or sessionId
	req, err := http.NewRequest("GET", "/get_swarms", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.GetSwarmsHandler)
	handler.ServeHTTP(rr, req)

	// Check status code
	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	// Check the response body
	var returnedSwarms []models.SwarmReport
	if err := json.NewDecoder(rr.Body).Decode(&returnedSwarms); err != nil {
		t.Fatalf("could not decode response body: %v", err)
	}

	if len(returnedSwarms) != 0 {
		t.Errorf("public request should return 0 swarms, got %d", len(returnedSwarms))
	}
}

func TestGetSwarmsHandler_ReporterSession(t *testing.T) {
	// Prepare a mock store with some data
	mockSwarms := []models.SwarmReport{
		{ID: "1", Description: "Reporter Swarm", ReporterSessionID: "reporter-123", ReportedTimestamp: time.Now()},
		{ID: "2", Description: "Other Swarm", ReporterSessionID: "other-456", ReportedTimestamp: time.Now()},
	}
	mockStore := &MockStore{Swarms: mockSwarms}

	// Initialize handlers with the mock store and swarm service
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	// Request WITH matching reporter_session cookie
	req, err := http.NewRequest("GET", "/get_swarms?sessionId=reporter-123", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "reporter_session", Value: "reporter-123"})

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.GetSwarmsHandler)
	handler.ServeHTTP(rr, req)

	// Check status code
	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	// Check the response body
	var returnedSwarms []models.SwarmReport
	if err := json.NewDecoder(rr.Body).Decode(&returnedSwarms); err != nil {
		t.Fatalf("could not decode response body: %v", err)
	}

	if len(returnedSwarms) != 1 {
		t.Errorf("reporter request should return 1 swarm, got %d", len(returnedSwarms))
	}

	if returnedSwarms[0].ID != "1" {
		t.Errorf("reporter request returned wrong swarm: got %s want 1", returnedSwarms[0].ID)
	}
}

func TestGetSwarmsHandler_BlocksUnauthorisedSessionEnumeration(t *testing.T) {
	mockStore := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: "1", Description: "Other Swarm", ReporterSessionID: "victim-session", ReportedTimestamp: time.Now()},
			{ID: "2", Description: "Null Swarm", ReporterSessionID: "null", ReportedTimestamp: time.Now()},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	for _, tc := range []struct {
		name   string
		query  string
		cookie string
	}{
		{"no cookie", "/get_swarms?sessionId=victim-session", ""},
		{"mismatched cookie", "/get_swarms?sessionId=victim-session", "attacker-session"},
		{"literal null cookie", "/get_swarms?sessionId=null", "null"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.query, nil)
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: "reporter_session", Value: tc.cookie})
			}
			rr := httptest.NewRecorder()
			h.GetSwarmsHandler(rr, req)

			var got []models.SwarmReport
			if err := json.NewDecoder(rr.Body).Decode(&got); err != nil {
				t.Fatalf("decode failed: %v", err)
			}
			if len(got) != 0 {
				t.Errorf("%s: expected 0 swarms, got %d", tc.name, len(got))
			}
		})
	}
}

func TestGetSwarmsHandler_NoSwarms(t *testing.T) {
	// Prepare a mock store with NO data
	mockStore := &MockStore{Swarms: []models.SwarmReport{}}

	// Initialize handlers with the mock store and swarm service
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/get_swarms", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.GetSwarmsHandler)
	handler.ServeHTTP(rr, req)

	// Check status code
	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	// Check the response body is "[]\n"
	body := strings.TrimSpace(rr.Body.String())
	if body != "[]" {
		t.Errorf("expected empty array '[]', got '%s'", body)
	}
}

func TestLoginHandler(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
		GoogleOAuthConfig: &oauth2.Config{
			RedirectURL:  "http://localhost/auth/google/callback",
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			Scopes:       []string{"email", "profile"},
			Endpoint:     google.Endpoint,
		},
	}

	req, err := http.NewRequest("GET", "/login", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.GoogleLoginHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusTemporaryRedirect {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusTemporaryRedirect)
	}
}

func TestGoogleCallbackHandler_InvalidState(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	} // No dependencies needed for this specific test case

	req, err := http.NewRequest("GET", "/auth/google/callback?state=", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.GoogleCallbackHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusUnauthorized {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusUnauthorized)
	}
}

func TestDashboardHandler_Unauthenticated(t *testing.T) {
	// No session in the mock store
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/dashboard", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	// We wrap the handler in the middleware for a complete test
	handler := h.RequireAuth(http.HandlerFunc(h.DashboardHandler))
	handler.ServeHTTP(rr, req)

	// Expect a redirect to the login page
	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}
}

func TestLogoutHandler(t *testing.T) {
	mockStore := &MockStore{
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "test-user"},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.LogoutHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}

	// Check that the session was deleted
	if _, ok := mockStore.Sessions["test-session-id"]; ok {
		t.Error("session was not deleted from the store")
	}
}

func TestAuthHandler_Authenticated(t *testing.T) {
	mockStore := &MockStore{
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "test-user", Username: "test@example.com", Role: "collector", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/auth", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.AuthHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusOK)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("could not decode response: %v", err)
	}

	if auth, ok := resp["authenticated"].(bool); !ok || !auth {
		t.Error("expected authenticated to be true")
	}
}

func TestPrepareSwarmHandler_ValidRequest(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	// Create a multipart form request
	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	if err := writer.WriteField("description", "A test swarm"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("latitude", "43.6532"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("longitude", "-79.3832"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("intersection", "Yonge & Bloor"); err != nil {
		t.Fatal(err)
	}
	// Create a dummy file part
	part, err := writer.CreateFormFile("media", "test.jpg")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00\x48\x00\x48\x00\x00\xff\xdb\x00\x43\x00\xff\xd8")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Errorf("Error closing writer: %v", err)
	}

	req, err := http.NewRequest("POST", "/prepare_swarm", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.PrepareSwarmHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusOK)
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("could not decode response: %v", err)
	}

	if _, ok := resp["referenceID"]; !ok {
		t.Error("expected referenceID in response")
	}
}

func TestPrepareSwarmHandler_VideoRequest(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	// Create a multipart form request with a video
	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	if err := writer.WriteField("description", "A test swarm with video"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("latitude", "43.6532"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("longitude", "-79.3832"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("intersection", "Yonge & Bloor"); err != nil {
		t.Fatal(err)
	}
	// Create a dummy video file part
	part, err := writer.CreateFormFile("media", "test.mp4")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm', 0x00, 0x00, 0x02, 0x00, 'i', 's', 'o', 'm', 'm', 'p', '4', '1'}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequest("POST", "/prepare_swarm", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.PrepareSwarmHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v, body: %s",
			status, http.StatusOK, rr.Body.String())
	}
}

func TestPrepareSwarmHandler_QuicktimeVideoRequest(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	// Create a multipart form request with a quicktime video
	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	if err := writer.WriteField("description", "A test swarm with MOV"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("latitude", "43.6532"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("longitude", "-79.3832"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("intersection", "Yonge & Bloor"); err != nil {
		t.Fatal(err)
	}
	// Create a dummy MOV file part
	part, err := writer.CreateFormFile("media", "test.mov")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte{0x00, 0x00, 0x00, 0x14, 'f', 't', 'y', 'p', 'q', 't', ' ', ' ', 0x00, 0x00, 0x00, 0x00, 'q', 't', ' ', ' '}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequest("POST", "/prepare_swarm", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.PrepareSwarmHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v, body: %s",
			status, http.StatusOK, rr.Body.String())
	}
}

func TestConfirmSwarmHandler_ValidRequest(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	// Create a multipart form request
	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	if err := writer.WriteField("referenceID", "11111111-1111-4111-8111-111111111111"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("description", "A test swarm"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("latitude", "43.6532"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("longitude", "-79.3832"); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("intersection", "Yonge & Bloor"); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("media", "test.jpg")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00\x48\x00\x48\x00\x00\xff\xdb\x00\x43\x00\xff\xd8")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Errorf("Error closing writer: %v", err)
	}

	req, err := http.NewRequest("POST", "/confirm_swarm", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.ConfirmSwarmHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusOK)
	}
}

func TestConfirmSwarmHandler_URLEncoded(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
		BucketName:   "test-bucket",
	}

	// Create a URL encoded request (like the frontend does)
	form := url.Values{}
	form.Set("referenceID", "22222222-2222-4222-8222-222222222222")
	form.Set("description", "A test swarm")
	form.Set("latitude", "43.6532")
	form.Set("longitude", "-79.3832")
	form.Set("intersection", "Yonge & Bloor")
	form.Add("mediaURLs", "https://storage.googleapis.com/test-bucket/22222222-2222-4222-8222-222222222222/test.jpg")

	req, err := http.NewRequest("POST", "/confirm_swarm", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.ConfirmSwarmHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v, body: %s",
			status, http.StatusOK, rr.Body.String())
	}
}

func TestConfirmSwarmHandler_InvalidReferenceID(t *testing.T) {
	for _, tc := range []struct {
		name string
		ref  string
	}{
		{"not a uuid", "not-a-valid-uuid"},
		{"uppercase uuid", "33333333-3333-4333-8333-33333333333A"},
		{"braced uuid", "{33333333-3333-4333-8333-333333333333}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockStore := &MockStore{}
			h := &Handlers{
				Store:        mockStore,
				SwarmService: service.NewSwarmService(mockStore),
			}

			form := url.Values{}
			form.Set("referenceID", tc.ref)
			form.Set("description", "A test swarm")
			form.Set("latitude", "43.6532")
			form.Set("longitude", "-79.3832")
			form.Set("intersection", "Yonge & Bloor")

			req := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			rr := httptest.NewRecorder()
			h.ConfirmSwarmHandler(rr, req)

			if rr.Code != http.StatusBadRequest {
				t.Errorf("%s: expected 400 Bad Request, got %d: %s", tc.name, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestConfirmSwarmHandler_RejectsSpoofedUpload(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
		BucketName:   "test-bucket",
	}

	body := new(bytes.Buffer)
	writer := multipart.NewWriter(body)
	_ = writer.WriteField("referenceID", "44444444-4444-4444-8444-444444444444")
	_ = writer.WriteField("description", "A test swarm")
	_ = writer.WriteField("latitude", "43.6532")
	_ = writer.WriteField("longitude", "-79.3832")
	_ = writer.WriteField("intersection", "Yonge & Bloor")
	part, err := writer.CreateFormFile("media", "spoof.mp4")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("<html><script>alert(1)</script></html>")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/confirm_swarm", body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	rr := httptest.NewRecorder()
	h.ConfirmSwarmHandler(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for spoofed upload, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestConfirmSwarmHandler_RejectsInvalidMediaURLs(t *testing.T) {
	swarmID := "55555555-5555-4555-8555-555555555555"
	cases := []struct {
		name string
		url  string
	}{
		{"evil host", "https://evil.example.com/test-bucket/" + swarmID + "/a.jpg"},
		{"wrong bucket", "https://storage.googleapis.com/other-bucket/" + swarmID + "/a.jpg"},
		{"wrong swarmID", "https://storage.googleapis.com/test-bucket/other-id/a.jpg"},
		{"path traversal", "https://storage.googleapis.com/test-bucket/" + swarmID + "/../other/a.jpg"},
		{"backslash path", "https://storage.googleapis.com/test-bucket/" + swarmID + "/a\\b.jpg"},
		{"query string", "https://storage.googleapis.com/test-bucket/" + swarmID + "/a.jpg?foo=bar"},
		{"javascript scheme", "javascript:alert(1)"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mockStore := &MockStore{}
			h := &Handlers{
				Store:        mockStore,
				SwarmService: service.NewSwarmService(mockStore),
				BucketName:   "test-bucket",
			}
			form := url.Values{}
			form.Set("referenceID", swarmID)
			form.Set("description", "A test swarm")
			form.Set("latitude", "43.6532")
			form.Set("longitude", "-79.3832")
			form.Set("intersection", "Yonge & Bloor")
			form.Add("mediaURLs", tc.url)

			req := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			h.ConfirmSwarmHandler(rr, req)

			if rr.Code != http.StatusBadRequest {
				t.Errorf("%s: expected 400 Bad Request, got %d: %s", tc.name, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestConfirmSwarmHandler_DuplicateReferenceID(t *testing.T) {
	existingID := "33333333-3333-4333-8333-333333333333"
	mockStore := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: existingID, Status: "Claimed", AssignedCollectorID: "collector-1"},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	form := url.Values{}
	form.Set("referenceID", existingID)
	form.Set("description", "Overwrite attempt")
	form.Set("latitude", "43.6532")
	form.Set("longitude", "-79.3832")
	form.Set("intersection", "Yonge & Bloor")

	req := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ConfirmSwarmHandler(rr, req)

	if rr.Code != http.StatusConflict {
		t.Errorf("expected 409 Conflict for duplicate referenceID, got %d: %s", rr.Code, rr.Body.String())
	}
	if mockStore.Swarms[0].Status != "Claimed" || mockStore.Swarms[0].AssignedCollectorID != "collector-1" {
		t.Errorf("existing swarm was unexpectedly modified: %+v", mockStore.Swarms[0])
	}
}
func TestSwarmListHandler_Unauthenticated(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/swarmlist", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(http.HandlerFunc(h.SwarmListHandler))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}
}

func TestCollectorsMapHandler_Unauthenticated(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/collectorsmap", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(http.HandlerFunc(h.CollectorsMapHandler))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}
}

func TestAdminHandler_Unauthorized(t *testing.T) {
	mockStore := &MockStore{
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "test-user", Role: "collector", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("site_admin", http.HandlerFunc(h.AdminHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusForbidden {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusForbidden)
	}
}

func TestGenerateSampleDataHandler(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	// Create a request with a session ID in the body
	body := strings.NewReader(`{"sessionId": "test-session-id"}`)
	req, err := http.NewRequest("POST", "/demo/generate_sample_data", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.GenerateSampleDataHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusOK)
	}

	// Check that swarms were created
	if len(mockStore.Swarms) == 0 {
		t.Error("expected sample swarms to be created")
	}
}

func TestApproveUserHandler(t *testing.T) {
	mockStore := &MockStore{
		Users: []models.User{
			{ID: "test-user-id", Status: "pending"},
		},
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "admin-user", Role: "site_admin", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	body := strings.NewReader("userID=test-user-id")
	req, err := http.NewRequest("POST", "/admin/approve_user", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("collector_admin", http.HandlerFunc(h.ApproveUserHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}

	if mockStore.Users[0].Status != "approved" {
		t.Error("expected user status to be approved")
	}
}

func TestRejectUserHandler(t *testing.T) {
	mockStore := &MockStore{
		Users: []models.User{
			{ID: "test-user-id", Status: "pending"},
		},
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "admin-user", Role: "site_admin", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	body := strings.NewReader("userID=test-user-id")
	req, err := http.NewRequest("POST", "/admin/reject_user", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("collector_admin", http.HandlerFunc(h.RejectUserHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}

	if len(mockStore.Users) != 0 {
		t.Error("expected user to be deleted")
	}
}

func TestDeleteSwarmHandler(t *testing.T) {
	mockStore := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: "test-swarm-id"},
		},
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "admin-user", Role: "site_admin", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	body := strings.NewReader("swarmID=test-swarm-id")
	req, err := http.NewRequest("POST", "/admin/delete_swarm", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("site_admin", http.HandlerFunc(h.DeleteSwarmHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}

	if len(mockStore.Swarms) != 0 {
		t.Error("expected swarm to be deleted")
	}
}

func TestPromoteUserHandler(t *testing.T) {
	mockStore := &MockStore{
		Users: []models.User{
			{ID: "test-user-id", Role: "collector", Status: "approved"},
		},
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "admin-user", Role: "site_admin", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	body := strings.NewReader("userID=test-user-id&role=collector_admin")
	req, err := http.NewRequest("POST", "/admin/promote_user", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("site_admin", http.HandlerFunc(h.PromoteUserHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}

	if mockStore.Users[0].Role != "collector_admin" {
		t.Error("expected user role to be updated")
	}
}

func TestUpdateSwarmStatusHandler(t *testing.T) {
	mockStore := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: "test-swarm-id", Status: "Claimed", AssignedCollectorID: "test-user"},
		},
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "test-user", Role: "collector", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	body := strings.NewReader(`{"id": "test-swarm-id", "status": "Verified"}`)
	req, err := http.NewRequest("POST", "/update_swarm_status", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("collector", http.HandlerFunc(h.UpdateSwarmStatusHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusOK)
	}

	if mockStore.Swarms[0].Status != "Verified" {
		t.Error("expected swarm status to be updated")
	}
}

func TestAssignSwarmHandler(t *testing.T) {
	mockStore := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: "test-swarm-id", Status: "Reported"},
		},
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "test-user", Username: "test@example.com", Role: "collector", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	body := strings.NewReader("swarmID=test-swarm-id&action=assign")
	req, err := http.NewRequest("POST", "/assign_swarm", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("collector", http.HandlerFunc(h.AssignSwarmHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}

	if mockStore.Swarms[0].AssignedCollectorID != "test-user" {
		t.Error("expected swarm to be assigned to the user")
	}
	if mockStore.Swarms[0].AssignedCollectorEmail != "test@example.com" {
		t.Error("expected swarm to be assigned to the user email")
	}
}

func TestClaimSwarmHandler(t *testing.T) {
	mockStore := &MockStore{
		Swarms: []models.SwarmReport{
			{ID: "test-swarm-id", Status: "Reported"},
		},
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "test-user", Username: "test@example.com", Role: "collector", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	body := strings.NewReader("swarmID=test-swarm-id")
	req, err := http.NewRequest("POST", "/claim_swarm", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("collector", http.HandlerFunc(h.ClaimSwarmHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}

	if mockStore.Swarms[0].AssignedCollectorID != "test-user" {
		t.Error("expected swarm to be assigned to the user ID")
	}
	if mockStore.Swarms[0].AssignedCollectorEmail != "test@example.com" {
		t.Error("expected swarm to be assigned to the user email")
	}
	if mockStore.Swarms[0].Status != "Claimed" {
		t.Errorf("expected swarm status to be 'Claimed', got '%s'", mockStore.Swarms[0].Status)
	}
}

func TestCollectorAdminHandler_Unauthorized(t *testing.T) {
	mockStore := &MockStore{
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "test-user", Role: "collector", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	req, err := http.NewRequest("GET", "/collector_admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("collector_admin", http.HandlerFunc(h.CollectorAdminHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusForbidden {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusForbidden)
	}
}

func TestLoginRouting(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
		GoogleOAuthConfig: &oauth2.Config{
			RedirectURL:  "http://localhost/auth/google/callback",
			ClientID:     "test-client-id",
			ClientSecret: "test-client-secret",
			Scopes:       []string{"email", "profile"},
			Endpoint:     google.Endpoint,
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", h.GoogleLoginHandler)

	req, err := http.NewRequest("GET", "/login", nil)
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusTemporaryRedirect {
		t.Errorf("mux returned wrong status code: got %v want %v",
			status, http.StatusTemporaryRedirect)
	}
}

func TestUsernameRegisterHandler(t *testing.T) {
	mockStore := &MockStore{}
	templateFuncs := template.FuncMap{
		"add": func(a, b int) int {
			return a + b
		},
	}
	tmpl, err := template.New("").Funcs(templateFuncs).ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("Error parsing templates: %v", err)
	}
	h := &Handlers{
		Store:           mockStore,
		SwarmService:    service.NewSwarmService(mockStore),
		LocationService: &MockLocationService{MockIntersection: "Test Intersection"},
		Templates:       tmpl,
	}

	body := strings.NewReader("email=test@example.com&password=password123&name=Test+User&phone=123456789&location=London&experience_years=5&equipment=Ladders&competency_notes=Professional")
	req, err := http.NewRequest("POST", "/auth/register", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.UsernameRegisterHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusOK)
	}

	if len(mockStore.Users) != 1 {
		t.Errorf("expected 1 user to be created, got %d", len(mockStore.Users))
	}

	if mockStore.Users[0].Email != "test@example.com" {
		t.Errorf("expected email to be test@example.com, got %s", mockStore.Users[0].Email)
	}

	if mockStore.Users[0].ExperienceYears != 5 {
		t.Errorf("expected experience_years to be 5, got %d", mockStore.Users[0].ExperienceYears)
	}

	if mockStore.Users[0].Equipment != "Ladders" {
		t.Errorf("expected equipment to be Ladders, got %s", mockStore.Users[0].Equipment)
	}

	if mockStore.Users[0].EmailVerified {
		t.Error("expected email_verified to be false")
	}

	if mockStore.Users[0].VerificationToken == "" {
		t.Error("expected verification_token to be set")
	}
}

func TestUnclaimSwarmHandler(t *testing.T) {
	mockStore := &MockStore{
		Swarms: []models.SwarmReport{
			{
				ID:                     "test-swarm-id",
				Status:                 "Claimed",
				AssignedCollectorID:    "test-user",
				AssignedCollectorEmail: "test@example.com",
			},
		},
		Sessions: map[string]models.Session{
			"test-session-id": {UserID: "test-user", Username: "test@example.com", Role: "collector", ExpiresAt: time.Now().Add(1 * time.Hour)},
		},
	}
	h := &Handlers{
		Store:        mockStore,
		SwarmService: service.NewSwarmService(mockStore),
	}

	body := strings.NewReader("swarmID=test-swarm-id")
	req, err := http.NewRequest("POST", "/unclaim_swarm", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session", Value: "test-session-id"})

	rr := httptest.NewRecorder()
	handler := h.RequireAuth(h.RequireRole("collector", http.HandlerFunc(h.UnclaimSwarmHandler)))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusSeeOther {
		t.Errorf("handler returned wrong status code: got %v want %v",
			status, http.StatusSeeOther)
	}

	if mockStore.Swarms[0].AssignedCollectorID != "" {
		t.Errorf("expected AssignedCollectorID to be empty, got %v", mockStore.Swarms[0].AssignedCollectorID)
	}
	if mockStore.Swarms[0].AssignedCollectorEmail != "" {
		t.Errorf("expected AssignedCollectorEmail to be empty, got %v", mockStore.Swarms[0].AssignedCollectorEmail)
	}
	if mockStore.Swarms[0].Status != "Reported" {
		t.Errorf("expected swarm status to be 'Reported', got '%s'", mockStore.Swarms[0].Status)
	}
}

func TestVerifyChecks(t *testing.T) {
	if 1+1 != 2 {
		t.Error("Math is broken")
	}
}
