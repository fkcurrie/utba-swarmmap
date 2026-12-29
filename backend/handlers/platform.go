// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/orgs"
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
		ctx := context.WithValue(r.Context(), SessionContextKey, session)
		next.ServeHTTP(w, r.WithContext(ctx))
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

	var orgsList []models.Organization
	if h.OrgStore != nil {
		var err error
		orgsList, err = h.OrgStore.ListOrganizations(r.Context())
		if err != nil {
			slog.Error("Failed to load organizations for platform console", "error", err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
	}

	residencyByCode := make(map[string]orgs.CountryRegionSpec)
	for _, o := range orgsList {
		if o.PreferredCountry != "" {
			if spec, ok := orgs.ResolveCountryResidency(o.PreferredCountry); ok {
				residencyByCode[o.PreferredCountry] = spec
			}
		}
	}

	var pendingOrgs, verifiedOrgs, suspendedOrgs int
	for _, o := range orgsList {
		switch o.Status {
		case "pending":
			pendingOrgs++
		case "verified":
			verifiedOrgs++
		case "suspended":
			suspendedOrgs++
		}
	}

	data := h.baseTemplateData("Platform Console", session)
	data["Config"] = cfg
	data["AuditLogs"] = logs
	data["Organizations"] = orgsList
	data["ResidencyByCode"] = residencyByCode
	data["PendingOrgs"] = pendingOrgs
	data["VerifiedOrgs"] = verifiedOrgs
	data["SuspendedOrgs"] = suspendedOrgs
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

var allowedOrgStatuses = map[string]bool{
	"pending":   true,
	"verified":  true,
	"suspended": true,
}

// PlatformUpdateOrgStatusHandler verifies, suspends, or returns an organisation to pending
// and records an immutable audit log entry.
func (h *Handlers) PlatformUpdateOrgStatusHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.OrgStore == nil {
		http.Error(w, "Organisation store not configured", http.StatusServiceUnavailable)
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
	slug := strings.ToLower(strings.TrimSpace(r.FormValue("slug")))
	newStatus := strings.ToLower(strings.TrimSpace(r.FormValue("status")))
	reason := strings.TrimSpace(r.FormValue("reason"))
	if slug == "" || !allowedOrgStatuses[newStatus] || reason == "" {
		http.Error(w, "Valid slug, status, and audit reason are required", http.StatusBadRequest)
		return
	}

	org, err := h.OrgStore.GetOrganizationBySlug(r.Context(), slug)
	if err != nil {
		slog.Error("Failed to look up organization for status update", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if org == nil {
		http.NotFound(w, r)
		return
	}

	prevStatus := org.Status
	org.Status = newStatus
	if err := h.OrgStore.UpsertOrganization(r.Context(), *org); err != nil {
		slog.Error("Failed to update organization status", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if h.PlatformStore != nil {
		entry := models.AuditLogEntry{
			Actor:     session.Username,
			Action:    "update_org_status",
			Reason:    reason,
			Timestamp: time.Now().UTC(),
			Before:    map[string]interface{}{"slug": org.Slug, "status": prevStatus},
			After:     map[string]interface{}{"slug": org.Slug, "status": newStatus},
		}
		if err := h.PlatformStore.AppendAuditLog(r.Context(), entry); err != nil {
			slog.Error("Failed to append org status audit log", "error", err)
		}
	}

	http.Redirect(w, r, "/platform", http.StatusSeeOther)
}
