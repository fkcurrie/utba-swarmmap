// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func (h *Handlers) isPlatformAdmin(session *models.Session) bool {
	if session == nil || session.AuthProvider != "google" || len(h.PlatformAdminEmails) == 0 {
		return false
	}
	email := strings.ToLower(strings.TrimSpace(session.Username))
	if email == "" {
		return false
	}
	return h.PlatformAdminEmails[email]
}

// RequirePlatformAdmin enforces Google OAuth-only access gated by PLATFORM_ADMIN_EMAILS (deny by default).
func (h *Handlers) RequirePlatformAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := h.getSession(r)
		if session == nil {
			http.Redirect(w, r, "/auth/google", http.StatusSeeOther)
			return
		}
		if !h.isPlatformAdmin(session) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(r.Context()))
	})
}

// PlatformConsoleHandler renders the metadata-only /platform control plane console.
func (h *Handlers) PlatformConsoleHandler(w http.ResponseWriter, r *http.Request) {
	session, _ := r.Context().Value(SessionContextKey).(*models.Session)
	if session == nil {
		session = h.getSession(r)
	}

	var cfg *models.PlatformConfig
	var logs []models.AuditLogEntry
	if h.PlatformStore != nil {
		var err error
		cfg, err = h.PlatformStore.GetPlatformConfig(r.Context())
		if err != nil {
			slog.Error("Failed to load platform config", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		logs, err = h.PlatformStore.GetRecentAuditLogs(r.Context(), 50)
		if err != nil {
			slog.Error("Failed to load audit logs", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
	} else {
		cfg = &models.PlatformConfig{
			ReadOnlyRegions:     map[string]bool{},
			PausedOrgIDs:        map[string]bool{},
			DeployFreezeRegions: map[string]bool{},
		}
	}

	data := map[string]interface{}{
		"Title":             "Platform Console",
		"Version":           h.Version,
		"BuildDate":         h.BuildDate,
		"User":              session,
		"Config":            cfg,
		"AuditLogs":         logs,
		"FrontendAssetsURL": h.FrontendAssetsURL,
		"MapboxToken":       h.MapboxToken,
	}
	if err := h.Templates.ExecuteTemplate(w, "platform.html", data); err != nil {
		slog.Error("Error executing platform template", "error", err)
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
	}
}

func configSnapshot(cfg *models.PlatformConfig) map[string]interface{} {
	return map[string]interface{}{
		"pauseIntake": cfg.PauseIntake,
		"disableAI":   cfg.DisableAI,
	}
}

// PlatformUpdateConfigHandler updates platform kill switches and appends an immutable audit log.
func (h *Handlers) PlatformUpdateConfigHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.PlatformStore == nil {
		http.Error(w, "Platform store not configured", http.StatusServiceUnavailable)
		return
	}
	session, _ := r.Context().Value(SessionContextKey).(*models.Session)
	if session == nil {
		session = h.getSession(r)
	}
	if !h.isPlatformAdmin(session) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	reason := strings.TrimSpace(r.FormValue("reason"))
	if reason == "" {
		http.Error(w, "Reason is required for platform config changes", http.StatusBadRequest)
		return
	}

	current, err := h.PlatformStore.GetPlatformConfig(r.Context())
	if err != nil {
		slog.Error("Failed to read platform config", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	before := configSnapshot(current)

	updated := *current
	updated.PauseIntake = r.FormValue("pauseIntake") == "on" || r.FormValue("pauseIntake") == "true"
	updated.DisableAI = r.FormValue("disableAI") == "on" || r.FormValue("disableAI") == "true"
	updated.UpdatedAt = time.Now().UTC()
	updated.UpdatedBy = session.Username

	if err := h.PlatformStore.SavePlatformConfig(r.Context(), updated); err != nil {
		slog.Error("Failed to save platform config", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	entry := models.AuditLogEntry{
		Actor:     session.Username,
		Action:    "update_platform_config",
		Reason:    reason,
		Timestamp: time.Now().UTC(),
		Before:    before,
		After:     configSnapshot(&updated),
	}
	if err := h.PlatformStore.AppendAuditLog(r.Context(), entry); err != nil {
		slog.Error("Failed to append audit log", "error", err)
	}

	http.Redirect(w, r, "/platform", http.StatusSeeOther)
}
