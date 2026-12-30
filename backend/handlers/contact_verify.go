// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/contactcheck"
)

const (
	smsCookieName = "sms_verified_phone"
	smsCookieTTL  = 30 * time.Minute
)

var fallbackSMSCookieKey []byte

func init() {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err == nil {
		fallbackSMSCookieKey = b
	}
}

func (h *Handlers) smsSigningKey() []byte {
	if h.SessionSigner != nil && len(h.SessionSigner.CurrentKey) >= minSessionKeyBytes {
		return h.SessionSigner.CurrentKey
	}
	return fallbackSMSCookieKey
}

func (h *Handlers) signVerifiedPhoneCookie(e164 string, now time.Time) string {
	exp := now.Add(smsCookieTTL).Unix()
	payload := fmt.Sprintf("%s|%d", e164, exp)
	mac := hmac.New(sha256.New, h.smsSigningKey())
	_, _ = mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

func (h *Handlers) isPhoneCookieVerified(r *http.Request, e164 string, now time.Time) bool {
	cookie, err := r.Cookie(smsCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	parts := strings.SplitN(cookie.Value, ".", 2)
	if len(parts) != 2 {
		return false
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, h.smsSigningKey())
	_, _ = mac.Write(rawPayload)
	wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(wantSig)) != 1 {
		return false
	}
	fields := strings.SplitN(string(rawPayload), "|", 2)
	if len(fields) != 2 || fields[0] != e164 {
		return false
	}
	expUnix, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || now.Unix() > expUnix {
		return false
	}
	return true
}

func shouldRequireSMS(hasMedia bool, lineType string, possibleDuplicate bool) bool {
	return !hasMedia || contactcheck.IsVoIPLineType(lineType) || possibleDuplicate
}

func phoneRegionHint(r *http.Request, preferredCountry string) string {
	if len(strings.TrimSpace(preferredCountry)) == 2 {
		return strings.ToUpper(strings.TrimSpace(preferredCountry))
	}
	if r != nil {
		if c := strings.ToUpper(strings.TrimSpace(r.Header.Get("CF-IPCountry"))); len(c) == 2 && c != "XX" && c != "T1" {
			return c
		}
	}
	return "CA"
}

// VerifySwarmEmailHandler confirms a reporter's optional email address via 1-click token.
func (h *Handlers) VerifySwarmEmailHandler(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" || len(token) > 128 {
		h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Invalid Link", "That email confirmation link is incomplete or invalid.", "/map", "Return to Live Map")
		return
	}
	swarms, err := h.Store.GetAllSwarms(r.Context())
	if err != nil {
		slog.Error("Failed to look up swarms for email verification", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	var matchedID string
	for i := range swarms {
		cand := swarms[i].EmailVerifyToken
		if cand != "" && len(cand) == len(token) && subtle.ConstantTimeCompare([]byte(cand), []byte(token)) == 1 {
			matchedID = swarms[i].ID
			break
		}
	}
	if matchedID == "" {
		h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Link Already Used or Expired", "This confirmation link is no longer valid — your report may already be confirmed.", "/map", "Return to Live Map")
		return
	}
	updates := []firestore.Update{
		{Path: "reporterEmailVerified", Value: true},
		{Path: "emailVerifyToken", Value: ""},
	}
	if err := h.Store.UpdateSwarm(r.Context(), matchedID, updates); err != nil {
		slog.Error("Failed to mark swarm email verified", "error", err, "swarmID", h.sanitize(matchedID)) // #nosec G706
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	h.renderMessagePageWithStatus(w, http.StatusOK, "Email Confirmed", "Thanks — your email address is now confirmed so nearby volunteer collectors know they can reach you.", "/map", "Return to Live Map")
}

// StartSMSVerifyHandler initiates an optional Twilio Verify SMS code for adaptive gating.
func (h *Handlers) StartSMSVerifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.SMSVerifier == nil {
		h.jsonError(w, "SMS verification is not configured on this server", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req struct {
		Phone string `json:"phone"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.jsonError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	e164, err := contactcheck.ValidatePhone(req.Phone, phoneRegionHint(r, ""))
	if err != nil {
		h.jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := h.SMSVerifier.StartVerification(r.Context(), e164); err != nil {
		slog.Error("Failed to start SMS verification", "error", err)
		h.jsonError(w, "Could not send verification SMS right now. Please try again shortly.", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "sent", "phoneE164": e164})
}

// CheckSMSVerifyHandler verifies an SMS OTP code and issues a short-lived signed cookie.
func (h *Handlers) CheckSMSVerifyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.SMSVerifier == nil {
		h.jsonError(w, "SMS verification is not configured on this server", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req struct {
		Phone string `json:"phone"`
		Code  string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.jsonError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	code := strings.TrimSpace(req.Code)
	if len(code) < 4 || len(code) > 10 {
		h.jsonError(w, "Please enter the verification code sent to your phone.", http.StatusBadRequest)
		return
	}
	e164, err := contactcheck.ValidatePhone(req.Phone, phoneRegionHint(r, ""))
	if err != nil {
		h.jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	ok, err := h.SMSVerifier.CheckVerification(r.Context(), e164, code)
	if err != nil {
		slog.Error("Failed to check SMS verification code", "error", err)
		h.jsonError(w, "Could not verify code right now. Please try again shortly.", http.StatusBadGateway)
		return
	}
	if !ok {
		h.jsonError(w, "That verification code was incorrect or expired.", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     smsCookieName,
		Value:    h.signVerifiedPhoneCookie(e164, time.Now().UTC()),
		Path:     "/",
		MaxAge:   int(smsCookieTTL.Seconds()),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"verified": true, "phoneE164": e164})
}

func (h *Handlers) buildSwarmEmailVerifyURL(r *http.Request, token string) string {
	scheme := "https"
	host := strings.TrimSpace(r.Host)
	if strings.HasPrefix(host, "localhost") || strings.HasPrefix(host, "127.0.0.1") {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s/swarm/verify-email?token=%s", scheme, host, url.QueryEscape(token))
}
