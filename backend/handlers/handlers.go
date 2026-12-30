// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fkcurrie/utba-swarmmap/analytics"
	"github.com/fkcurrie/utba-swarmmap/contactcheck"
	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/service"
	"github.com/fkcurrie/utba-swarmmap/store"
	"github.com/google/uuid"
	"golang.org/x/oauth2"
)

type AIService interface {
	InterpretFeedback(ctx context.Context, rawText string, feedbackType string, fbCtx FeedbackContext) (string, error)
}

type Handlers struct {
	Store               store.Storer
	PlatformStore       store.PlatformStorer
	OrgStore            store.OrgStorer
	AggregateStore      store.AggregateStorer
	AnalyticsStore      AnalyticsStorer
	GeoIPResolver       analytics.GeoIPResolver
	EmailMXResolver     contactcheck.MXResolver
	PhoneLookup         contactcheck.PhoneLookupClient
	SMSVerifier         contactcheck.SMSVerifier
	EmailSender         contactcheck.EmailSender
	SwarmService        service.SwarmService
	LocationService     LocationService
	GitHubService       GitHubService
	AIService           AIService
	SpeciesClassifier   SpeciesClassifier
	SpeciesDailyCap     *DailyAICounter
	GoogleOAuthConfig   *oauth2.Config
	SessionSigner       *SessionSigner
	TurnstileVerifier   TurnstileVerifier
	TurnstileSiteKey    string
	UploadSigner        SignedPostPolicyGenerator
	PlatformAdminEmails map[string]bool
	RegionHosts         map[string]string
	SiteConfig          models.SiteConfig
	Version             string
	BuildDate           string
	Templates           *template.Template
	FrontendAssetsURL   string
	MapboxToken         string
	BucketName          string
	GithubToken         string
	GithubRepo          string
}

func (h *Handlers) effectiveSiteConfig() models.SiteConfig {
	cfg := models.DefaultSiteConfig()
	if h.SiteConfig.AppName != "" {
		cfg.AppName = h.SiteConfig.AppName
	}
	if h.SiteConfig.Tagline != "" {
		cfg.Tagline = h.SiteConfig.Tagline
	}
	if h.SiteConfig.OriginLabel != "" {
		cfg.OriginLabel = h.SiteConfig.OriginLabel
	}
	if h.SiteConfig.ContactEmail != "" {
		cfg.ContactEmail = h.SiteConfig.ContactEmail
	}
	if h.SiteConfig.DSAREmail != "" {
		cfg.DSAREmail = h.SiteConfig.DSAREmail
	} else if h.SiteConfig.ContactEmail != "" {
		cfg.DSAREmail = h.SiteConfig.ContactEmail
	}
	if h.SiteConfig.DefaultZoom > 0 {
		cfg.DefaultLat = h.SiteConfig.DefaultLat
		cfg.DefaultLng = h.SiteConfig.DefaultLng
		cfg.DefaultZoom = h.SiteConfig.DefaultZoom
	}
	return cfg
}

func (h *Handlers) baseTemplateData(title string, session *models.Session) map[string]interface{} {
	return map[string]interface{}{
		"Title":             title,
		"Site":              h.effectiveSiteConfig(),
		"Version":           h.Version,
		"BuildDate":         h.BuildDate,
		"User":              session,
		"FrontendAssetsURL": h.FrontendAssetsURL,
		"MapboxToken":       h.MapboxToken,
		"TurnstileSiteKey":  h.TurnstileSiteKey,
	}
}

func (h *Handlers) jsonError(w http.ResponseWriter, message string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": message}); err != nil {
		slog.Error("Failed to encode JSON error response", "error", err, "message", h.sanitize(message)) // #nosec G706
	}
}

// sameOrgScope enforces strict club-level tenant isolation.
// site_admin can view all clubs and legacy unassigned records (orgID=="");
// club collectors and collector_admins may access only documents matching their own orgID.
func sameOrgScope(session *models.Session, docOrgID string) bool {
	if session == nil {
		return false
	}
	if session.Role == "site_admin" {
		return true
	}
	return session.OrgID == docOrgID
}

func (h *Handlers) sanitize(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\n", ""), "\r", "")
}

func (h *Handlers) IndexHandler(w http.ResponseWriter, r *http.Request) {
	path := h.sanitize(r.URL.Path)
	slog.Debug("IndexHandler called", "path", path) // #nosec G706
	if path != "/" {
		slog.Debug("Path not /, returning NotFound", "path", path) // #nosec G706
		http.NotFound(w, r)
		return
	}

	session := h.getSession(r)
	if session != nil {
		slog.Debug("IndexHandler: session found", "userID", h.sanitize(session.UserID), "role", session.Role)
	} else {
		slog.Debug("IndexHandler: no session found")
	}

	data := h.baseTemplateData("Home", session)

	// Issue an HttpOnly reporter_session cookie for unauthenticated visitors so
	// GetSwarms can scope reports to the caller's own browser session.
	if _, err := r.Cookie("reporter_session"); err != nil {
		http.SetCookie(w, &http.Cookie{
			Name:     "reporter_session",
			Value:    uuid.New().String(),
			Path:     "/",
			MaxAge:   86400 * 30,
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		})
	}

	err := h.Templates.ExecuteTemplate(w, "index.html", data)
	if err != nil {
		slog.Error("Error executing template", "error", err, "path", path, "hasSession", session != nil) // #nosec G706
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
		return
	}
}

// MapHandler renders the interactive live swarm map page (/map).
func (h *Handlers) MapHandler(w http.ResponseWriter, r *http.Request) {
	session := h.getSession(r)
	data := h.baseTemplateData("Live Map", session)

	if slug := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("org"))); slug != "" && h.OrgStore != nil {
		if org, orgErr := h.OrgStore.GetOrganizationBySlug(r.Context(), slug); orgErr == nil && org != nil && org.Status == "verified" {
			data["ActiveClubName"] = org.Name
			data["ActiveClubSlug"] = org.Slug
			data["ActiveClubHasTerms"] = orgHasLocalTerms(org)
		}
	}

	if _, err := r.Cookie("reporter_session"); err != nil {
		http.SetCookie(w, &http.Cookie{
			Name:     "reporter_session",
			Value:    uuid.New().String(),
			Path:     "/",
			MaxAge:   86400 * 30,
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		})
	}

	if err := h.Templates.ExecuteTemplate(w, "map.html", data); err != nil {
		slog.Error("Error executing map template", "error", err, "hasSession", session != nil) // #nosec G706
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
		return
	}
}

func (h *Handlers) GetSwarmsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		h.jsonError(w, "Only GET method is allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	querySessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	session := h.getSession(r)

	effectiveSessionID := ""
	if session != nil {
		effectiveSessionID = querySessionID
	} else if cookie, err := r.Cookie("reporter_session"); err == nil && cookie.Value != "" && cookie.Value != "null" {
		// Never trust an arbitrary query sessionId for unauthenticated callers.
		if querySessionID == "" || subtle.ConstantTimeCompare([]byte(querySessionID), []byte(cookie.Value)) == 1 {
			effectiveSessionID = cookie.Value
		}
	}

	currentReports, err := h.SwarmService.GetSwarms(ctx, effectiveSessionID, session)
	if err != nil {
		slog.Error("Error fetching reports from service", "error", err) // #nosec G706
		h.jsonError(w, "Error fetching reports", http.StatusInternalServerError)
		return
	}

	now := time.Now().UTC()
	for i := range currentReports {
		currentReports[i].ReportedMediaURLs = h.signMediaURLs(currentReports[i].ReportedMediaURLs, now)
		currentReports[i].CapturedMediaURLs = h.signMediaURLs(currentReports[i].CapturedMediaURLs, now)
	}

	slog.Info("Returning swarms", "count", len(currentReports)) // #nosec G706
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(currentReports); err != nil {
		slog.Error("Error encoding reports to JSON", "error", err) // #nosec G706
	}
}
