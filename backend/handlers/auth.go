// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/oauth2"
)

// LoginPageHandler renders the login page, redirecting signed-in users to /dashboard.
func (h *Handlers) LoginPageHandler(w http.ResponseWriter, r *http.Request) {
	if h.getSession(r) != nil {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	err := h.Templates.ExecuteTemplate(w, "login.html", h.baseTemplateData("Login", nil))
	if err != nil {
		slog.Error("Error rendering login page", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
}

// dummyBcryptHash is generated at startup to equalise login response timing when an account does not exist.
var dummyBcryptHash []byte

func init() {
	if h, err := bcrypt.GenerateFromPassword([]byte(uuid.NewString()), bcrypt.DefaultCost); err == nil {
		dummyBcryptHash = h
	}
}

// RegisterPageHandler renders the registration page with verified clubs for routing.
func (h *Handlers) RegisterPageHandler(w http.ResponseWriter, r *http.Request) {
	data := h.baseTemplateData("Register", nil)
	if h.OrgStore != nil {
		if allOrgs, err := h.OrgStore.ListOrganizations(r.Context()); err == nil {
			verified := make([]models.Organization, 0, len(allOrgs))
			for _, o := range allOrgs {
				if o.Status == "verified" && !o.IsTest {
					verified = append(verified, o)
				}
			}
			data["Organizations"] = verified
		}
	}
	if orgSlug := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("org"))); orgSlug != "" {
		data["SelectedOrgSlug"] = orgSlug
		if h.OrgStore != nil {
			if org, orgErr := h.OrgStore.GetOrganizationBySlug(r.Context(), orgSlug); orgErr == nil && org != nil && org.Status == "verified" && orgHasLocalTerms(org) {
				data["SelectedOrgName"] = org.Name
				data["SelectedOrgHasTerms"] = true
			}
		}
	}
	err := h.Templates.ExecuteTemplate(w, "register.html", data)
	if err != nil {
		slog.Error("Error rendering register page", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
}

// UsernameLoginHandler handles login requests with username and password.
func (h *Handlers) UsernameLoginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Limit request body size to prevent memory exhaustion
	r.Body = http.MaxBytesReader(w, r.Body, 1048576) // 1MB

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address == "" {
		h.renderLoginPageWithError(w, "Invalid email or password")
		return
	}
	email = strings.ToLower(addr.Address)
	password := r.FormValue("password")

	ctx := r.Context()
	user, err := h.Store.GetUserByEmail(ctx, email)
	if err != nil {
		slog.Error("Error getting user by email", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if user == nil || user.PasswordHash == "" {
		_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
		h.renderLoginPageWithError(w, "Invalid email or password")
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		h.renderLoginPageWithError(w, "Invalid email or password")
		return
	}

	if !user.EmailVerified {
		h.renderLoginPageWithError(w, "Email not verified. Please check your email for the verification link.")
		return
	}

	if user.Status != "approved" {
		h.showPendingApprovalPage(w, user.Name)
		return
	}

	h.createSessionAndRedirect(w, r, user, "password")
}

// UsernameRegisterHandler handles registration requests with username and password.
func (h *Handlers) UsernameRegisterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Limit request body size to prevent memory exhaustion
	r.Body = http.MaxBytesReader(w, r.Body, 1048576) // 1MB

	turnstileToken := r.FormValue("cf-turnstile-response")
	if turnstileToken == "" {
		turnstileToken = r.FormValue("turnstileToken")
	}
	if code, msg := h.verifyTurnstileIfEnabled(r, turnstileToken); code != 0 {
		h.renderRegisterPageWithError(w, msg)
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address == "" {
		h.renderRegisterPageWithError(w, "Please provide a valid email address")
		return
	}
	email = strings.ToLower(addr.Address)
	password := r.FormValue("password")
	name := r.FormValue("name")
	phone := r.FormValue("phone")
	location := r.FormValue("location")
	experienceYearsStr := r.FormValue("experience_years")
	equipment := r.FormValue("equipment")
	competencyNotes := r.FormValue("competency_notes")

	experienceYears := 0
	if strings.TrimSpace(experienceYearsStr) != "" {
		parsedYears, convErr := strconv.Atoi(strings.TrimSpace(experienceYearsStr))
		if convErr != nil || parsedYears < 0 || parsedYears > 100 {
			h.renderRegisterPageWithError(w, "Years of experience must be a whole number between 0 and 100")
			return
		}
		experienceYears = parsedYears
	}

	var matchedOrgID string
	if orgSlug := strings.ToLower(strings.TrimSpace(r.FormValue("org_slug"))); orgSlug != "" && h.OrgStore != nil {
		if org, orgErr := h.OrgStore.GetOrganizationBySlug(r.Context(), orgSlug); orgErr == nil && org != nil && org.Status == "verified" {
			matchedOrgID = org.ID
		}
	}

	ctx := r.Context()
	existingUser, err := h.Store.GetUserByEmail(ctx, email)
	if err != nil {
		slog.Error("Error checking existing user", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if existingUser != nil {
		// Return the same confirmation as new registrations to prevent email enumeration.
		h.renderMessagePage(w, "Application Submitted", "Your application has been submitted. If this email is eligible, check your inbox to verify your account.")
		return
	}

	if len(password) < 8 {
		h.renderRegisterPageWithError(w, "Password must be at least 8 characters long")
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		slog.Error("Error hashing password", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	verificationToken := uuid.New().String()

	user := models.User{
		OrgID:             matchedOrgID,
		Email:             email,
		Name:              name,
		Phone:             phone,
		Location:          location,
		Role:              "collector",
		Status:            "pending",
		PasswordHash:      string(hashedPassword),
		EmailVerified:     false,
		VerificationToken: verificationToken,
		CreatedAt:         time.Now(),
		ExperienceYears:   experienceYears,
		Equipment:         equipment,
		CompetencyNotes:   competencyNotes,
	}

	userID, err := h.Store.CreateUser(ctx, user)
	if err != nil {
		slog.Error("Error creating user", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	user.ID = userID

	slog.Info("User created", "userID", h.sanitize(userID)) // #nosec G706

	// Send notification to admins
	h.sendAdminNotification(user)

	h.renderMessagePage(w, "Application Submitted", "Your application has been submitted successfully. Please check your email to verify your account. An administrator will review your application soon.")
}

func (h *Handlers) sendAdminNotification(user models.User) {
	// Log only non-sensitive metadata until transactional email dispatch is configured.
	slog.Info("Admin notification queued",
		"event", "new_collector_access_request",
		"userID", h.sanitize(user.ID), // #nosec G706
	)
}

// VerifyEmailHandler handles email verification with a token.
func (h *Handlers) VerifyEmailHandler(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Verification Link Incomplete", "This email verification link is missing its token. Please open the full link from your email or sign in again.", "/login", "Return to Login")
		return
	}

	ctx := r.Context()
	user, err := h.Store.GetUserByVerificationToken(ctx, token)
	if err != nil {
		slog.Error("Error getting user by verification token", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if user == nil {
		h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Verification Link Expired", "This email verification link is invalid or has already been used. Please sign in or request a new link.", "/login", "Return to Login")
		return
	}

	err = h.Store.UpdateUserFields(ctx, user.ID, map[string]interface{}{
		"email_verified":     true,
		"verification_token": "",
	})
	if err != nil {
		slog.Error("Error updating user email verification", "error", err, "userID", h.sanitize(user.ID)) // #nosec G706
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	h.renderMessagePage(w, "Email Verified", "Your email has been verified. You can now log in.")
}

func (h *Handlers) createSessionAndRedirect(w http.ResponseWriter, r *http.Request, user *models.User, authProvider string) {
	session := models.Session{
		UserID:       user.ID,
		OrgID:        user.OrgID,
		Username:     user.Email,
		Role:         user.Role,
		AuthProvider: authProvider,
		TokenVersion: user.TokenVersion,
		ExpiresAt:    time.Now().Add(24 * time.Hour),
	}

	var cookieValue string
	var err error
	if h.SessionSigner != nil {
		cookieValue, err = h.SessionSigner.Sign(&session)
	} else {
		cookieValue, err = h.Store.CreateSession(r.Context(), session)
	}
	if err != nil {
		slog.Error("Failed to create session", "error", err, "userID", h.sanitize(user.ID)) // #nosec G706
		http.Error(w, "Failed to create session", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    cookieValue,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (h *Handlers) renderLoginPageWithError(w http.ResponseWriter, errorMsg string) {
	data := h.baseTemplateData("Login", nil)
	data["Error"] = errorMsg
	err := h.Templates.ExecuteTemplate(w, "login.html", data)
	if err != nil {
		slog.Error("Error rendering login page with error", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
}

func (h *Handlers) renderRegisterPageWithError(w http.ResponseWriter, errorMsg string) {
	data := h.baseTemplateData("Register", nil)
	data["Error"] = errorMsg
	err := h.Templates.ExecuteTemplate(w, "register.html", data)
	if err != nil {
		slog.Error("Error rendering register page with error", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
}

func (h *Handlers) renderMessagePage(w http.ResponseWriter, title, message string) {
	h.renderMessagePageWithStatus(w, http.StatusOK, title, message, "", "")
}

func (h *Handlers) renderMessagePageWithStatus(w http.ResponseWriter, status int, title, message, returnURL, returnText string) {
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	data := h.baseTemplateData(title, nil)
	data["Message"] = message
	if returnURL != "" {
		data["ReturnURL"] = returnURL
		data["ReturnText"] = returnText
	}
	err := h.Templates.ExecuteTemplate(w, "message.html", data)
	if err != nil {
		slog.Error("Error rendering message page", "error", err)
		if status == http.StatusOK {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
		return
	}
}

func (h *Handlers) showPendingApprovalPage(w http.ResponseWriter, name string) {
	data := h.baseTemplateData("Pending Approval", nil)
	data["Name"] = name
	err := h.Templates.ExecuteTemplate(w, "pending-approval.html", data)
	if err != nil {
		slog.Error("Error rendering pending approval page", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
}

func (h *Handlers) GoogleLoginHandler(w http.ResponseWriter, r *http.Request) {
	slog.Debug("GoogleLoginHandler called", "path", h.sanitize(r.URL.Path)) // #nosec G706
	if h.GoogleOAuthConfig == nil || strings.TrimSpace(h.GoogleOAuthConfig.ClientID) == "" {
		h.renderMessagePageWithStatus(w, http.StatusServiceUnavailable, "Google Sign-In Unavailable", "Google sign-in is not configured on this server. Please sign in with your email address and password.", "/login", "Return to Login")
		return
	}
	state := uuid.New().String()

	// Store state in a cookie to verify it in the callback
	http.SetCookie(w, &http.Cookie{
		Name:     "oauth_state",
		Value:    state,
		Path:     "/",
		MaxAge:   300, // 5 minutes
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	url := h.GoogleOAuthConfig.AuthCodeURL(state, oauth2.SetAuthURLParam("prompt", "select_account"))
	slog.Debug("Redirecting to Google Auth")
	http.Redirect(w, r, url, http.StatusTemporaryRedirect)
}

// Apple Sign-in stubs were removed in favour of Google OAuth and email/password auth.

// ForgotPasswordHandler handles password reset requests.
func (h *Handlers) ForgotPasswordHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		err := h.Templates.ExecuteTemplate(w, "forgot-password.html", h.baseTemplateData("Forgot Password", nil))
		if err != nil {
			slog.Error("Error rendering forgot-password page", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
		return
	}

	// Limit request body size to prevent memory exhaustion
	r.Body = http.MaxBytesReader(w, r.Body, 1048576) // 1MB

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if addr, err := mail.ParseAddress(email); err == nil && addr.Address != "" {
		email = strings.ToLower(addr.Address)
	}

	ctx := r.Context()
	user, err := h.Store.GetUserByEmail(ctx, email)
	if err != nil {
		slog.Error("Error getting user by email", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if user != nil {
		resetToken := uuid.New().String()
		expiresAt := time.Now().Add(1 * time.Hour)

		err = h.Store.UpdateUserFields(ctx, user.ID, map[string]interface{}{
			"reset_token":            resetToken,
			"reset_token_expires_at": expiresAt,
		})
		if err != nil {
			slog.Error("Error updating user reset token", "error", err, "userID", h.sanitize(user.ID)) // #nosec G706
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		slog.Info("Password reset requested", "userID", h.sanitize(user.ID)) // #nosec G706
	}

	h.renderMessagePage(w, "Reset Email Sent", "If an account exists with that email, a password reset link has been sent.")
}

// ResetPasswordHandler handles the actual password reset.
func (h *Handlers) ResetPasswordHandler(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Reset Link Incomplete", "This password reset link is missing its token. Please request a new reset email.", "/auth/forgot-password", "Request New Reset Link")
		return
	}

	if r.Method == http.MethodGet {
		user, err := h.Store.GetUserByResetToken(r.Context(), token)
		if err != nil {
			slog.Error("Error getting user by reset token", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		if user == nil || user.ResetTokenExpiresAt.Before(time.Now()) {
			h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Reset Link Expired", "This password reset link is invalid or has expired. Please request a new reset email.", "/auth/forgot-password", "Request New Reset Link")
			return
		}
		data := h.baseTemplateData("Reset Password", nil)
		data["Token"] = token
		err = h.Templates.ExecuteTemplate(w, "reset-password.html", data)
		if err != nil {
			slog.Error("Error rendering reset-password page", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
		return
	}

	// Limit request body size to prevent memory exhaustion
	r.Body = http.MaxBytesReader(w, r.Body, 1048576) // 1MB

	password := r.FormValue("password")
	ctx := r.Context()

	user, err := h.Store.GetUserByResetToken(ctx, token)
	if err != nil {
		slog.Error("Error getting user by reset token", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if user == nil || user.ResetTokenExpiresAt.Before(time.Now()) {
		h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Reset Link Expired", "This password reset link is invalid or has expired. Please request a new reset email.", "/auth/forgot-password", "Request New Reset Link")
		return
	}

	if len(password) < 8 {
		data := h.baseTemplateData("Reset Password", nil)
		data["Token"] = token
		data["Error"] = "Password must be at least 8 characters long"
		err := h.Templates.ExecuteTemplate(w, "reset-password.html", data)
		if err != nil {
			slog.Error("Error rendering reset-password page with error", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		slog.Error("Error hashing password", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	err = h.Store.UpdateUserFields(ctx, user.ID, map[string]interface{}{
		"password_hash":          string(hashedPassword),
		"reset_token":            "",
		"reset_token_expires_at": time.Time{},
		"token_version":          user.TokenVersion + 1,
	})
	if err != nil {
		slog.Error("Error updating user password", "error", err, "userID", h.sanitize(user.ID)) // #nosec G706
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	slog.Info("Password reset successful", "userID", h.sanitize(user.ID)) // #nosec G706

	h.renderMessagePage(w, "Password Reset Successful", "Your password has been reset. You can now log in with your new password.")
}

// LogoutHandler logs out the user by deleting their session.
func (h *Handlers) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session")
	if err == nil && cookie.Value != "" && h.SessionSigner == nil {
		if err := h.Store.DeleteSession(r.Context(), cookie.Value); err != nil {
			slog.Error("Failed to delete session", "error", err)
		}
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// AuthHandler checks the user's authentication status and returns it as JSON.
func (h *Handlers) AuthHandler(w http.ResponseWriter, r *http.Request) {
	session := h.getSession(r)
	if session == nil {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]interface{}{"authenticated": false}); err != nil {
			slog.Error("Failed to encode auth response", "error", err)
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"authenticated": true,
		"user":          session,
	}); err != nil {
		slog.Error("Failed to encode auth response", "error", err)
	}
}

// GoogleCallbackHandler handles the callback from Google OAuth2.
func (h *Handlers) GoogleCallbackHandler(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	// Verify state using constant-time comparison to prevent CSRF and timing leaks.
	cookie, err := r.Cookie("oauth_state")
	if err != nil || cookie == nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		slog.Warn("Invalid OAuth state", "hasCookie", cookie != nil && cookie.Value != "", "hasState", state != "")
		http.Error(w, "Invalid state parameter", http.StatusUnauthorized)
		return
	}

	// Clear the state cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "oauth_state",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	ctx := r.Context()
	token, err := h.GoogleOAuthConfig.Exchange(ctx, code)
	if err != nil {
		slog.Error("Failed to exchange code for token", "error", err)
		http.Error(w, "Failed to authenticate", http.StatusInternalServerError)
		return
	}

	client := h.GoogleOAuthConfig.Client(ctx, token)
	resp, err := client.Get("https://www.googleapis.com/oauth2/v2/userinfo")
	if err != nil {
		slog.Error("Failed to get user info", "error", err)
		http.Error(w, "Failed to get user info", http.StatusInternalServerError)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	var userInfo struct {
		Email         string `json:"email"`
		Name          string `json:"name"`
		VerifiedEmail bool   `json:"verified_email"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&userInfo); err != nil {
		slog.Error("Failed to decode user info", "error", err)
		http.Error(w, "Failed to get user info", http.StatusInternalServerError)
		return
	}
	if !userInfo.VerifiedEmail {
		slog.Warn("Rejected Google OAuth login with unverified email")
		http.Error(w, "Email address is not verified", http.StatusForbidden)
		return
	}
	userInfo.Email = strings.ToLower(strings.TrimSpace(userInfo.Email))
	if userInfo.Email == "" {
		http.Error(w, "Failed to get user info", http.StatusInternalServerError)
		return
	}

	existingUser, err := h.Store.GetUserByEmail(ctx, userInfo.Email)
	if err != nil {
		slog.Error("Failed to query user", "error", err)
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}

	if existingUser == nil {
		user := models.User{
			Email:         userInfo.Email,
			Name:          userInfo.Name,
			Role:          "collector",
			Status:        "pending",
			EmailVerified: true, // Google emails are already verified
			CreatedAt:     time.Now(),
		}

		_, err = h.Store.CreateUser(ctx, user)
		if err != nil {
			slog.Error("Failed to create user", "error", err)
			http.Error(w, "Failed to create user", http.StatusInternalServerError)
			return
		}

		h.showPendingApprovalPage(w, userInfo.Name)
		return
	}

	if existingUser.Status != "approved" {
		h.showPendingApprovalPage(w, existingUser.Name)
		return
	}

	h.createSessionAndRedirect(w, r, existingUser, "google")
}
