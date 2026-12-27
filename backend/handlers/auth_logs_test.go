// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"html/template"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func TestAuthHandlers_DoNotLogTokensOrPII(t *testing.T) {
	var logBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(origLogger)

	tmpl, err := template.New("message.html").Parse("<html>{{.Title}}: {{.Message}}</html>")
	if err != nil {
		t.Fatal(err)
	}

	mockStore := &MockStore{
		Users: []models.User{
			{ID: "existing-1", Email: "secret-reset@example.com", Role: "collector"},
		},
	}
	h := &Handlers{
		Store:     mockStore,
		Templates: tmpl,
	}

	// 1. Registration should not log verification token or applicant PII.
	regForm := url.Values{
		"email":            {"applicant-pii@example.com"},
		"password":         {"supersecretpassword"},
		"name":             {"Sensitive Applicant Name"},
		"phone":            {"555-0199"},
		"location":         {"123 Secret Street"},
		"experience_years": {"5"},
		"equipment":        {"private smoker"},
		"competency_notes": {"confidential notes"},
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/register", strings.NewReader(regForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.UsernameRegisterHandler(rr, req)

	if len(mockStore.Users) != 2 {
		t.Fatalf("expected new user to be created, got %d users", len(mockStore.Users))
	}
	verifToken := mockStore.Users[1].VerificationToken
	if verifToken == "" {
		t.Fatal("expected verification token to be generated")
	}

	// 2. Forgot password should not log reset token or email.
	fpForm := url.Values{"email": {"secret-reset@example.com"}}
	fpReq := httptest.NewRequest(http.MethodPost, "/auth/forgot-password", strings.NewReader(fpForm.Encode()))
	fpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fpRR := httptest.NewRecorder()
	h.ForgotPasswordHandler(fpRR, fpReq)

	resetToken := mockStore.Users[0].ResetToken
	if resetToken == "" {
		t.Fatal("expected reset token to be generated")
	}

	// 3. Invalid OAuth callback should not log expected or actual state.
	expectedState := "expected-oauth-state-secret"
	actualState := "actual-oauth-state-secret"
	cbReq := httptest.NewRequest(http.MethodGet, "/auth/google/callback?state="+actualState, nil)
	cbReq.AddCookie(&http.Cookie{Name: "oauth_state", Value: expectedState})
	cbRR := httptest.NewRecorder()
	h.GoogleCallbackHandler(cbRR, cbReq)

	// 4. Lookup errors should not log raw verification or reset tokens.
	errStore := &MockStore{ReturnError: true}
	errH := &Handlers{Store: errStore, Templates: tmpl}
	rawVerif := "raw-verif-token-secret"
	rawReset := "raw-reset-token-secret"
	errH.VerifyEmailHandler(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/auth/verify-email?token="+rawVerif, nil))
	errH.ResetPasswordHandler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/auth/reset-password?token="+rawReset, strings.NewReader("password=newpassword123")))

	logs := logBuf.String()
	forbidden := []string{
		verifToken,
		resetToken,
		expectedState,
		actualState,
		rawVerif,
		rawReset,
		"applicant-pii@example.com",
		"Sensitive Applicant Name",
		"123 Secret Street",
		"confidential notes",
		"secret-reset@example.com",
	}
	for _, secret := range forbidden {
		if strings.Contains(logs, secret) {
			t.Errorf("log output leaked sensitive value %q:\n%s", secret, logs)
		}
	}
}
