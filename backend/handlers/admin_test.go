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

func TestRejectUserHandler_PreventsPrivilegeEscalation(t *testing.T) {
	mockStore := &MockStore{
		Users: []models.User{
			{ID: "admin-1", Role: "site_admin", Status: "approved"},
			{ID: "cadmin-1", Role: "collector_admin", Status: "approved"},
			{ID: "pending-col", Role: "collector", Status: "pending"},
		},
	}
	h := &Handlers{Store: mockStore}

	cadminSession := &models.Session{UserID: "cadmin-2", Role: "collector_admin"}
	sadminSession := &models.Session{UserID: "admin-2", Role: "site_admin"}

	// collector_admin cannot reject site_admin or approved collector_admin.
	for _, targetID := range []string{"admin-1", "cadmin-1"} {
		form := url.Values{"userID": {targetID}}
		req := httptest.NewRequest(http.MethodPost, "/admin/reject_user", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, cadminSession))
		rr := httptest.NewRecorder()
		h.RejectUserHandler(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("collector_admin rejecting %s: expected 403, got %d", targetID, rr.Code)
		}
	}

	// site_admin also cannot delete site_admin via RejectUserHandler.
	form := url.Values{"userID": {"admin-1"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/reject_user", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, sadminSession))
	rr := httptest.NewRecorder()
	h.RejectUserHandler(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("site_admin rejecting site_admin: expected 403, got %d", rr.Code)
	}

	// collector_admin can reject pending collector and is redirected to /collector_admin.
	okForm := url.Values{"userID": {"pending-col"}}
	okReq := httptest.NewRequest(http.MethodPost, "/admin/reject_user", strings.NewReader(okForm.Encode()))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okReq = okReq.WithContext(context.WithValue(okReq.Context(), SessionContextKey, cadminSession))
	okRR := httptest.NewRecorder()
	h.RejectUserHandler(okRR, okReq)
	if okRR.Code != http.StatusSeeOther || okRR.Header().Get("Location") != "/collector_admin" {
		t.Errorf("expected 303 redirect to /collector_admin, got %d -> %q", okRR.Code, okRR.Header().Get("Location"))
	}
}

func TestApproveUserHandler_RoleChecksAndRedirect(t *testing.T) {
	mockStore := &MockStore{
		Users: []models.User{
			{ID: "pending-cadmin", Role: "collector_admin", Status: "pending"},
			{ID: "pending-col", Role: "collector", Status: "pending"},
		},
	}
	h := &Handlers{Store: mockStore}

	cadminSession := &models.Session{UserID: "cadmin-1", Role: "collector_admin"}
	badForm := url.Values{"userID": {"pending-cadmin"}}
	badReq := httptest.NewRequest(http.MethodPost, "/admin/approve_user", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq = badReq.WithContext(context.WithValue(badReq.Context(), SessionContextKey, cadminSession))
	badRR := httptest.NewRecorder()
	h.ApproveUserHandler(badRR, badReq)
	if badRR.Code != http.StatusForbidden {
		t.Errorf("expected 403 when collector_admin approves collector_admin, got %d", badRR.Code)
	}

	okForm := url.Values{"userID": {"pending-col"}}
	okReq := httptest.NewRequest(http.MethodPost, "/admin/approve_user", strings.NewReader(okForm.Encode()))
	okReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okReq = okReq.WithContext(context.WithValue(okReq.Context(), SessionContextKey, cadminSession))
	okRR := httptest.NewRecorder()
	h.ApproveUserHandler(okRR, okReq)
	if okRR.Code != http.StatusSeeOther || okRR.Header().Get("Location") != "/collector_admin" {
		t.Errorf("expected 303 redirect to /collector_admin, got %d -> %q", okRR.Code, okRR.Header().Get("Location"))
	}
}
