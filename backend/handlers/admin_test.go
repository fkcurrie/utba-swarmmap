// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func TestAdminHandler(t *testing.T) {
	mockStore := &MockStore{
		Users: []models.User{
			{ID: "user1", Email: "user1@example.com", Role: "collector"},
		},
		Swarms: []models.SwarmReport{
			{ID: "swarm1", Status: "Reported"},
		},
	}
	tmpl, _ := template.New("admin.html").Parse("<html>Admin Page</html>")
	h := &Handlers{
		Store:     mockStore,
		Templates: tmpl,
	}

	req, _ := http.NewRequest("GET", "/admin", nil)
	session := &models.Session{
		UserID:    "admin-id",
		Username:  "admin@example.com",
		Role:      "site_admin",
		ExpiresAt: time.Now().Add(1 * time.Hour),
	}
	ctx := context.WithValue(req.Context(), SessionContextKey, session)
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.AdminHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}
}

func TestCollectorAdminHandler(t *testing.T) {
	mockStore := &MockStore{
		Users: []models.User{
			{ID: "user1", Email: "user1@example.com", Role: "collector"},
		},
	}
	tmpl, _ := template.New("collector_admin.html").Parse("<html>Collector Admin Page</html>")
	h := &Handlers{
		Store:     mockStore,
		Templates: tmpl,
	}

	req, _ := http.NewRequest("GET", "/collector_admin", nil)
	session := &models.Session{
		UserID:    "cadmin-id",
		Username:  "cadmin@example.com",
		Role:      "collector_admin",
		ExpiresAt: time.Now().Add(1 * time.Hour),
	}
	ctx := context.WithValue(req.Context(), SessionContextKey, session)
	req = req.WithContext(ctx)

	rr := httptest.NewRecorder()
	handler := http.HandlerFunc(h.CollectorAdminHandler)
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}
}

func TestBootstrapHandler_DisabledWithoutToken(t *testing.T) {
	mockStore := &MockStore{}
	h := &Handlers{Store: mockStore}

	req := httptest.NewRequest(http.MethodPost, "/bootstrap", nil)
	rr := httptest.NewRecorder()
	h.BootstrapHandler(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("expected 404 when BootstrapToken is empty, got %d", rr.Code)
	}
}

func TestBootstrapHandler_RequiresValidTokenAndRunsOnce(t *testing.T) {
	tmpl, err := template.New("bootstrap.html").Parse("<html>{{.Success}}{{.Error}}</html>")
	if err != nil {
		t.Fatal(err)
	}
	mockStore := &MockStore{}
	h := &Handlers{
		Store:          mockStore,
		Templates:      tmpl,
		BootstrapToken: "test-secret-bootstrap-token",
	}

	// Wrong token rejected.
	badForm := url.Values{
		"name":            {"Admin"},
		"email":           {"admin@example.com"},
		"bootstrap_token": {"wrong-token"},
	}
	badReq := httptest.NewRequest(http.MethodPost, "/bootstrap", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRR := httptest.NewRecorder()
	h.BootstrapHandler(badRR, badReq)
	if badRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong token, got %d", badRR.Code)
	}
	if len(mockStore.Users) != 0 {
		t.Fatalf("expected no users created, got %d", len(mockStore.Users))
	}

	// Valid token creates the initial site_admin (with normalised email).
	okForm := url.Values{
		"name":            {" Admin "},
		"email":           {" Admin@Example.COM "},
		"bootstrap_token": {"test-secret-bootstrap-token"},
	}
	okReq := httptest.NewRequest(http.MethodPost, "/bootstrap", strings.NewReader(okForm.Encode()))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okRR := httptest.NewRecorder()
	h.BootstrapHandler(okRR, okReq)
	if okRR.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid bootstrap, got %d: %s", okRR.Code, okRR.Body.String())
	}
	if len(mockStore.Users) != 1 || mockStore.Users[0].Role != "site_admin" || mockStore.Users[0].Email != "admin@example.com" || mockStore.Users[0].Name != "Admin" {
		t.Fatalf("expected single normalised site_admin user, got %+v", mockStore.Users)
	}

	// Second attempt fails closed with 403.
	dupReq := httptest.NewRequest(http.MethodPost, "/bootstrap", strings.NewReader(okForm.Encode()))
	dupReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	dupRR := httptest.NewRecorder()
	h.BootstrapHandler(dupRR, dupReq)
	if dupRR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on second bootstrap attempt, got %d", dupRR.Code)
	}
}
