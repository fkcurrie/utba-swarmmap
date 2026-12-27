// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"strings"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/service"
	"github.com/fkcurrie/utba-swarmmap/store"
	"golang.org/x/oauth2"
)

type AIService interface {
	InterpretFeedback(ctx context.Context, rawText string, feedbackType string, fbCtx FeedbackContext) (string, error)
}

type Handlers struct {
	Store             store.Storer
	SwarmService      service.SwarmService
	LocationService   LocationService
	GitHubService     GitHubService
	AIService         AIService
	GoogleOAuthConfig *oauth2.Config
	SiteConfig        models.SiteConfig
	Version           string
	BuildDate         string
	Templates         *template.Template
	FrontendAssetsURL string
	MapboxToken       string
	GithubToken       string
	GithubRepo        string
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
	}
}

func (h *Handlers) jsonError(w http.ResponseWriter, message string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": message}); err != nil {
		slog.Error("Failed to encode JSON error response", "error", err, "message", h.sanitize(message)) // #nosec G706
	}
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

	err := h.Templates.ExecuteTemplate(w, "index.html", data)
	if err != nil {
		slog.Error("Error executing template", "error", err, "path", path, "hasSession", session != nil) // #nosec G706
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
	sessionID := r.URL.Query().Get("sessionId")
	session := h.getSession(r)

	currentReports, err := h.SwarmService.GetSwarms(ctx, sessionID, session)
	if err != nil {
		slog.Error("Error fetching reports from service", "error", err) // #nosec G706
		h.jsonError(w, "Error fetching reports", http.StatusInternalServerError)
		return
	}

	slog.Info("Returning swarms", "count", len(currentReports)) // #nosec G706
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(currentReports); err != nil {
		slog.Error("Error encoding reports to JSON", "error", err) // #nosec G706
	}
}
