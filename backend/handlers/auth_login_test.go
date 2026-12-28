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
	"golang.org/x/crypto/bcrypt"
)

func TestUsernameLoginHandlerFlows(t *testing.T) {
	mem := newE2EMemoryStore()
	ctx := context.Background()

	hash, err := bcrypt.GenerateFromPassword([]byte("CorrectHorseBatteryStaple!"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	_, _ = mem.CreateUser(ctx, models.User{
		Email: "approved@club.org", Name: "Ada", OrgID: "org-a", Role: "collector",
		Status: "approved", EmailVerified: true, PasswordHash: string(hash), TokenVersion: 2,
	})
	_, _ = mem.CreateUser(ctx, models.User{
		Email: "unverified@club.org", Name: "Eve", OrgID: "org-a", Role: "collector",
		Status: "approved", EmailVerified: false, PasswordHash: string(hash),
	})
	_, _ = mem.CreateUser(ctx, models.User{
		Email: "pending@club.org", Name: "Pat", OrgID: "org-a", Role: "collector",
		Status: "pending", EmailVerified: true, PasswordHash: string(hash),
	})

	tmpl := template.Must(template.New("login.html").Parse(`ERR:{{.Error}}`))
	template.Must(tmpl.New("pending-approval.html").Parse(`Pending:{{.Name}}`))

	signer, err := NewSessionSigner([]byte("0123456789abcdef0123456789abcdef"), nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	h := &Handlers{Store: mem, Templates: tmpl, SessionSigner: signer}

	post := func(email, password string) *httptest.ResponseRecorder {
		vals := url.Values{"email": {email}, "password": {password}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.UsernameLoginHandler(rr, req)
		return rr
	}

	// Non-POST rejected.
	getRR := httptest.NewRecorder()
	h.UsernameLoginHandler(getRR, httptest.NewRequest(http.MethodGet, "/login", nil))
	if getRR.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /login: want 405, got %d", getRR.Code)
	}

	// Invalid email format.
	if rr := post("not-an-email", "x"); !strings.Contains(rr.Body.String(), "Invalid email or password") {
		t.Fatalf("bad email: %s", rr.Body.String())
	}
	// Unknown user.
	if rr := post("nobody@club.org", "x"); !strings.Contains(rr.Body.String(), "Invalid email or password") {
		t.Fatalf("unknown user: %s", rr.Body.String())
	}
	// Wrong password.
	if rr := post("approved@club.org", "wrong"); !strings.Contains(rr.Body.String(), "Invalid email or password") {
		t.Fatalf("wrong password: %s", rr.Body.String())
	}
	// Unverified email.
	if rr := post("unverified@club.org", "CorrectHorseBatteryStaple!"); !strings.Contains(rr.Body.String(), "Email not verified") {
		t.Fatalf("unverified: %s", rr.Body.String())
	}
	// Pending approval.
	if rr := post("pending@club.org", "CorrectHorseBatteryStaple!"); !strings.Contains(rr.Body.String(), "Pending") {
		t.Fatalf("pending: %s", rr.Body.String())
	}
	// Valid approved user (case-insensitive email) redirects to /dashboard with HttpOnly Secure session cookie.
	okRR := post("APPROVED@CLUB.ORG", "CorrectHorseBatteryStaple!")
	if okRR.Code != http.StatusSeeOther || okRR.Header().Get("Location") != "/dashboard" {
		t.Fatalf("valid login: want 303 -> /dashboard, got %d -> %q", okRR.Code, okRR.Header().Get("Location"))
	}
	cookies := okRR.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "session" || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("unexpected session cookie: %+v", cookies)
	}

	// WithSession attaches verified session on valid cookie and ignores invalid cookies.
	var seen *models.Session
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = r.Context().Value(SessionContextKey).(*models.Session)
		w.WriteHeader(http.StatusOK)
	})

	reqValid := httptest.NewRequest(http.MethodGet, "/", nil)
	reqValid.AddCookie(cookies[0])
	rrValid := httptest.NewRecorder()
	h.WithSession(next).ServeHTTP(rrValid, reqValid)
	if seen == nil || seen.Username != "approved@club.org" || seen.OrgID != "org-a" || seen.TokenVersion != 2 {
		t.Fatalf("WithSession did not attach expected session: %+v", seen)
	}

	seen = nil
	reqBad := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBad.AddCookie(&http.Cookie{Name: "session", Value: "tampered"})
	h.WithSession(next).ServeHTTP(httptest.NewRecorder(), reqBad)
	if seen != nil {
		t.Fatalf("expected nil session on tampered cookie, got %+v", seen)
	}
}

func TestLogoutAndAuthStatusHandlers(t *testing.T) {
	mem := newE2EMemoryStore()
	signer, err := NewSessionSigner([]byte("0123456789abcdef0123456789abcdef"), nil, 24*time.Hour)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	h := &Handlers{Store: mem, SessionSigner: signer}

	// Unauthenticated /api/auth.
	anonRR := httptest.NewRecorder()
	h.AuthHandler(anonRR, httptest.NewRequest(http.MethodGet, "/api/auth", nil))
	if anonRR.Code != http.StatusOK || !strings.Contains(anonRR.Body.String(), `"authenticated":false`) {
		t.Fatalf("anon auth: %d %s", anonRR.Code, anonRR.Body.String())
	}

	// Authenticated /api/auth.
	tok, err := signer.Sign(&models.Session{UserID: "u1", Username: "ada@club.org", Role: "collector", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	authReq := httptest.NewRequest(http.MethodGet, "/api/auth", nil)
	authReq.AddCookie(&http.Cookie{Name: "session", Value: tok})
	authRR := httptest.NewRecorder()
	h.AuthHandler(authRR, authReq)
	if authRR.Code != http.StatusOK || !strings.Contains(authRR.Body.String(), `"authenticated":true`) {
		t.Fatalf("auth ok: %d %s", authRR.Code, authRR.Body.String())
	}

	// Logout clears cookie and redirects to /.
	outReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
	outReq.AddCookie(&http.Cookie{Name: "session", Value: tok})
	outRR := httptest.NewRecorder()
	h.LogoutHandler(outRR, outReq)
	if outRR.Code != http.StatusSeeOther || outRR.Header().Get("Location") != "/" {
		t.Fatalf("logout: want 303 -> /, got %d -> %q", outRR.Code, outRR.Header().Get("Location"))
	}
	if cs := outRR.Result().Cookies(); len(cs) != 1 || cs[0].MaxAge != -1 || !cs[0].HttpOnly || !cs[0].Secure {
		t.Fatalf("expected cleared HttpOnly Secure session cookie, got %+v", cs)
	}

	// Store-backed session logout deletes session without SessionSigner.
	hStore := &Handlers{Store: mem}
	sid, _ := mem.CreateSession(context.Background(), models.Session{UserID: "u2", Username: "bob@club.org", Role: "collector"})
	sReq := httptest.NewRequest(http.MethodPost, "/logout", nil)
	sReq.AddCookie(&http.Cookie{Name: "session", Value: sid})
	hStore.LogoutHandler(httptest.NewRecorder(), sReq)
	if got, _ := mem.GetSession(context.Background(), sid); got != nil {
		t.Fatalf("expected store session deleted on logout, got %+v", got)
	}
}

func TestForgotAndResetPasswordFlows(t *testing.T) {
	mem := newE2EMemoryStore()
	ctx := context.Background()

	uid, _ := mem.CreateUser(ctx, models.User{
		Email: "reset@club.org", Name: "R", Role: "collector", Status: "approved", TokenVersion: 3,
	})
	tmpl := template.Must(template.New("forgot-password.html").Parse(`FORGOT`))
	template.Must(tmpl.New("reset-password.html").Parse(`RESET:{{.Token}}:{{.Error}}`))
	template.Must(tmpl.New("message.html").Parse(`MSG:{{.Title}}:{{.Message}}`))
	h := &Handlers{Store: mem, Templates: tmpl}

	// GET forgot-password page.
	fgGet := httptest.NewRecorder()
	h.ForgotPasswordHandler(fgGet, httptest.NewRequest(http.MethodGet, "/forgot-password", nil))
	if fgGet.Code != http.StatusOK || !strings.Contains(fgGet.Body.String(), "FORGOT") {
		t.Fatalf("GET forgot-password: %d %s", fgGet.Code, fgGet.Body.String())
	}

	// POST forgot-password returns generic confirmation for unknown email.
	fgUnknown := httptest.NewRequest(http.MethodPost, "/forgot-password", strings.NewReader("email=nobody@club.org"))
	fgUnknown.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fgUnknownRR := httptest.NewRecorder()
	h.ForgotPasswordHandler(fgUnknownRR, fgUnknown)
	if !strings.Contains(fgUnknownRR.Body.String(), "Reset Email Sent") {
		t.Fatalf("expected non-enumerating message, got %s", fgUnknownRR.Body.String())
	}

	// POST forgot-password sets reset token on existing user (case-insensitive).
	fgKnown := httptest.NewRequest(http.MethodPost, "/forgot-password", strings.NewReader("email=RESET@CLUB.ORG"))
	fgKnown.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	fgKnownRR := httptest.NewRecorder()
	h.ForgotPasswordHandler(fgKnownRR, fgKnown)
	u, _ := mem.GetUserByEmail(ctx, "reset@club.org")
	if u == nil || u.ResetToken == "" {
		t.Fatalf("expected reset token set, got %+v", u)
	}
	token := u.ResetToken

	// Missing token -> 400.
	rsMiss := httptest.NewRecorder()
	h.ResetPasswordHandler(rsMiss, httptest.NewRequest(http.MethodGet, "/reset-password", nil))
	if rsMiss.Code != http.StatusBadRequest {
		t.Fatalf("missing token: want 400, got %d", rsMiss.Code)
	}

	// GET reset form with token.
	rsGet := httptest.NewRecorder()
	h.ResetPasswordHandler(rsGet, httptest.NewRequest(http.MethodGet, "/reset-password?token="+token, nil))
	if rsGet.Code != http.StatusOK || !strings.Contains(rsGet.Body.String(), token) {
		t.Fatalf("GET reset-password: %d %s", rsGet.Code, rsGet.Body.String())
	}

	// Short password rejected with helpful message.
	rsShort := httptest.NewRequest(http.MethodPost, "/reset-password?token="+token, strings.NewReader("password=short"))
	rsShort.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rsShortRR := httptest.NewRecorder()
	h.ResetPasswordHandler(rsShortRR, rsShort)
	if !strings.Contains(rsShortRR.Body.String(), "at least 8 characters") {
		t.Fatalf("short password: %s", rsShortRR.Body.String())
	}

	// Valid password resets hash, clears token, and bumps token_version.
	rsOK := httptest.NewRequest(http.MethodPost, "/reset-password?token="+token, strings.NewReader("password=NewStrongPassword123!"))
	rsOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rsOKRR := httptest.NewRecorder()
	h.ResetPasswordHandler(rsOKRR, rsOK)
	after, _ := mem.GetUserByEmail(ctx, "reset@club.org")
	if after == nil || after.ID != uid || after.ResetToken != "" || after.TokenVersion != 4 {
		t.Fatalf("expected cleared token and token_version=4, got %+v", after)
	}

	// Reusing cleared token fails with 400.
	rsReuse := httptest.NewRequest(http.MethodPost, "/reset-password?token="+token, strings.NewReader("password=AnotherPassword123!"))
	rsReuse.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rsReuseRR := httptest.NewRecorder()
	h.ResetPasswordHandler(rsReuseRR, rsReuse)
	if rsReuseRR.Code != http.StatusBadRequest {
		t.Fatalf("reused token: want 400, got %d", rsReuseRR.Code)
	}
}

func TestVerifyEmailHandlerFlows(t *testing.T) {
	mem := newE2EMemoryStore()
	ctx := context.Background()
	_, _ = mem.CreateUser(ctx, models.User{
		Email: "verify@club.org", Role: "collector", Status: "pending", VerificationToken: "tok-ok",
	})
	tmpl := template.Must(template.New("message.html").Parse(`MSG:{{.Title}}`))
	h := &Handlers{Store: mem, Templates: tmpl}

	missRR := httptest.NewRecorder()
	h.VerifyEmailHandler(missRR, httptest.NewRequest(http.MethodGet, "/verify", nil))
	if missRR.Code != http.StatusBadRequest {
		t.Fatalf("missing token: want 400, got %d", missRR.Code)
	}

	badRR := httptest.NewRecorder()
	h.VerifyEmailHandler(badRR, httptest.NewRequest(http.MethodGet, "/verify?token=nope", nil))
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("bad token: want 400, got %d", badRR.Code)
	}

	okRR := httptest.NewRecorder()
	h.VerifyEmailHandler(okRR, httptest.NewRequest(http.MethodGet, "/verify?token=tok-ok", nil))
	if okRR.Code != http.StatusOK || !strings.Contains(okRR.Body.String(), "Email Verified") {
		t.Fatalf("valid token: %d %s", okRR.Code, okRR.Body.String())
	}
	u, _ := mem.GetUserByEmail(ctx, "verify@club.org")
	if u == nil || !u.EmailVerified || u.VerificationToken != "" {
		t.Fatalf("expected verified email and cleared token, got %+v", u)
	}
}
