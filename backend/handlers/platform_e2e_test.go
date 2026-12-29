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
	"golang.org/x/crypto/bcrypt"
)

func TestPlatformOwnerFullOAuthLifecycle(t *testing.T) {
	mux, _, orgStore, platStore, signer := buildE2ETestServer(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Seed a pending club to exercise pending -> verified -> suspended lifecycle.
	if err := orgStore.UpsertOrganization(context.Background(), models.Organization{
		ID:               "org-plat-test",
		Slug:             "plat-test-club",
		Name:             "Platform Test Club",
		Status:           "pending",
		PreferredCountry: "GB",
		RetentionDays:    30,
	}); err != nil {
		t.Fatalf("seed org: %v", err)
	}

	// Sign a Google OAuth platform admin session matching PLATFORM_ADMIN_EMAILS.
	tok, err := signer.Sign(&models.Session{
		UserID:       "plat-owner",
		Username:     "owner@beeswarmmap.org",
		Role:         "site_admin",
		AuthProvider: "google",
		CSRFToken:    "plat-csrf",
		ExpiresAt:    time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("sign platform session: %v", err)
	}
	cookie := &http.Cookie{Name: "session", Value: tok}
	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Password-only site_admin MUST get 403 on /platform.
	pwTok, err := signer.Sign(&models.Session{
		UserID:       "pw-admin",
		Username:     "owner@beeswarmmap.org",
		Role:         "site_admin",
		AuthProvider: "password",
		CSRFToken:    "pw-csrf",
		ExpiresAt:    time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("sign password session: %v", err)
	}
	pwReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/platform", nil)
	pwReq.AddCookie(&http.Cookie{Name: "session", Value: pwTok})
	pwResp, err := client.Do(pwReq)
	if err != nil {
		t.Fatalf("GET /platform (password): %v", err)
	}
	_ = pwResp.Body.Close()
	if pwResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for password session on /platform, got %d", pwResp.StatusCode)
	}

	// 2. Google OAuth owner opens /platform -> 200.
	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/platform", nil)
	getReq.AddCookie(cookie)
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET /platform (google): %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for Google owner on /platform, got %d", getResp.StatusCode)
	}

	// 3. Toggle pauseIntake + disableAI with audit reason.
	cfgForm := url.Values{
		"csrf_token":  {"plat-csrf"},
		"pauseIntake": {"on"},
		"disableAI":   {"on"},
		"reason":      {"E2E maintenance drill"},
	}
	cfgReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/platform/config", strings.NewReader(cfgForm.Encode()))
	cfgReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	cfgReq.AddCookie(cookie)
	cfgResp, err := client.Do(cfgReq)
	if err != nil {
		t.Fatalf("POST /platform/config: %v", err)
	}
	_ = cfgResp.Body.Close()
	if cfgResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on /platform/config, got %d", cfgResp.StatusCode)
	}
	if !platStore.cfg.PauseIntake || !platStore.cfg.DisableAI {
		t.Fatalf("expected PauseIntake and DisableAI enabled, got %+v", platStore.cfg)
	}

	// 4. Transition org pending -> verified -> confirm /c/{slug} redirects.
	setStatus := func(status, reason string) int {
		f := url.Values{
			"csrf_token": {"plat-csrf"},
			"slug":       {"plat-test-club"},
			"status":     {status},
			"reason":     {reason},
		}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/platform/orgs/status", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /platform/orgs/status (%s): %v", status, err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := setStatus("verified", "Approved after phone check"); code != http.StatusSeeOther {
		t.Fatalf("expected 303 verifying org, got %d", code)
	}
	slugResp, err := client.Get(srv.URL + "/c/plat-test-club")
	if err != nil {
		t.Fatalf("GET /c/plat-test-club (verified): %v", err)
	}
	_ = slugResp.Body.Close()
	if slugResp.StatusCode != http.StatusTemporaryRedirect && slugResp.StatusCode != http.StatusFound && slugResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect for verified /c/plat-test-club, got %d", slugResp.StatusCode)
	}

	// 5. Transition verified -> suspended -> confirm /c/{slug} returns 404.
	if code := setStatus("suspended", "Temporary pause"); code != http.StatusSeeOther {
		t.Fatalf("expected 303 suspending org, got %d", code)
	}
	suspResp, err := client.Get(srv.URL + "/c/plat-test-club")
	if err != nil {
		t.Fatalf("GET /c/plat-test-club (suspended): %v", err)
	}
	_ = suspResp.Body.Close()
	if suspResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for suspended /c/plat-test-club, got %d", suspResp.StatusCode)
	}

	if len(platStore.logs) < 3 {
		t.Fatalf("expected >= 3 audit log entries, got %d", len(platStore.logs))
	}
}

func TestEmailVerificationAndPasswordResetEndToEnd(t *testing.T) {
	mux, memStore, _, _, _ := buildE2ETestServer(t)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	hash, err := bcrypt.GenerateFromPassword([]byte("InitialPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	memStore.mu.Lock()
	memStore.users["u-verify"] = models.User{
		ID:                  "u-verify",
		Email:               "verify-me@example.org",
		Name:                "Verify User",
		Role:                "collector",
		Status:              "approved",
		EmailVerified:       false,
		VerificationToken:   "tok-verify-123",
		ResetToken:          "tok-reset-456",
		ResetTokenExpiresAt: time.Now().Add(time.Hour),
		PasswordHash:        string(hash),
	}
	memStore.mu.Unlock()

	// 1. Click through real email verification link -> 200 HTML confirmation.
	vResp, err := http.Get(srv.URL + "/auth/verify-email?token=tok-verify-123")
	if err != nil {
		t.Fatalf("GET verify-email: %v", err)
	}
	_ = vResp.Body.Close()
	if vResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid verification token, got %d", vResp.StatusCode)
	}
	memStore.mu.Lock()
	verified := memStore.users["u-verify"].EmailVerified
	memStore.mu.Unlock()
	if !verified {
		t.Fatal("expected user EmailVerified=true after clicking verification link")
	}

	// Reusing the same verification token must fail with 400.
	vAgain, err := http.Get(srv.URL + "/auth/verify-email?token=tok-verify-123")
	if err != nil {
		t.Fatalf("GET verify-email reuse: %v", err)
	}
	_ = vAgain.Body.Close()
	if vAgain.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 reusing verification token, got %d", vAgain.StatusCode)
	}

	// 2. Click through real password reset link -> update password.
	rForm := url.Values{"password": {"BrandNewPass123!"}}
	rResp, err := http.PostForm(srv.URL+"/auth/reset-password?token=tok-reset-456", rForm)
	if err != nil {
		t.Fatalf("POST reset-password: %v", err)
	}
	_ = rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid reset token, got %d", rResp.StatusCode)
	}

	// Old password must fail; new password must succeed.
	noFollow := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	oldResp, err := noFollow.PostForm(srv.URL+"/auth/login", url.Values{
		"email":    {"verify-me@example.org"},
		"password": {"InitialPass123!"},
	})
	if err != nil {
		t.Fatalf("POST login old password: %v", err)
	}
	_ = oldResp.Body.Close()
	if oldResp.StatusCode == http.StatusSeeOther {
		t.Fatal("expected old password to fail after reset")
	}
	newResp, err := noFollow.PostForm(srv.URL+"/auth/login", url.Values{
		"email":    {"verify-me@example.org"},
		"password": {"BrandNewPass123!"},
	})
	if err != nil {
		t.Fatalf("POST login new password: %v", err)
	}
	_ = newResp.Body.Close()
	if newResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected new password login redirect 303, got %d", newResp.StatusCode)
	}
}
