// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"log/slog"
	"net/http"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/models"
)

func (h *Handlers) AdminHandler(w http.ResponseWriter, r *http.Request) {
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok {
		slog.Error("Could not retrieve session from context")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	allUsers, err := h.Store.GetAllUsers(r.Context())
	if err != nil {
		slog.Error("Error getting all users", "error", err)
		http.Error(w, "Failed to retrieve users", http.StatusInternalServerError)
		return
	}

	allSwarms, err := h.Store.GetAllSwarms(r.Context())
	if err != nil {
		slog.Error("Error getting all swarms", "error", err)
		http.Error(w, "Failed to retrieve swarms", http.StatusInternalServerError)
		return
	}

	var pendingUsers []models.User
	for _, user := range allUsers {
		if user.Status == "pending" {
			pendingUsers = append(pendingUsers, user)
		}
	}

	var reportedSwarms, capturedSwarms int
	for _, swarm := range allSwarms {
		switch swarm.Status {
		case "Reported", "Claimed", "Verified":
			reportedSwarms++
		case "Captured":
			capturedSwarms++
		}
	}

	rangeStr := r.URL.Query().Get("range")
	if rangeStr == "" {
		rangeStr = "7d"
	}
	days := 7 // Default to 7 days
	switch rangeStr {
	case "24h":
		days = 1
	case "30d":
		days = 30
	case "60d":
		days = 60
	case "6m":
		days = 180
	case "12m":
		days = 365
	}

	visits, err := h.Store.GetVisitCounts(r.Context(), days)
	if err != nil {
		slog.Error("Error getting visit counts", "error", err)
		// We can choose to fail silently here and just not show the visits
		visits = make(map[string]int)
	}

	data := h.baseTemplateData("Admin Dashboard", session)
	data["PendingUsers"] = pendingUsers
	data["AllUsers"] = allUsers
	data["AllSwarms"] = allSwarms
	data["ReportedSwarms"] = reportedSwarms
	data["CapturedSwarms"] = capturedSwarms
	data["VisitCounts"] = visits
	err = h.Templates.ExecuteTemplate(w, "admin.html", data)
	if err != nil {
		slog.Error("Error executing admin template", "error", err)
		http.Error(w, "Failed to parse admin template", http.StatusInternalServerError)
		return
	}
}

// BootstrapHandler was removed in favour of Google OAuth-only PLATFORM_ADMIN_EMAILS (/platform).

func adminRedirectTarget(session *models.Session) string {
	if session != nil && session.Role == "site_admin" {
		return "/admin"
	}
	return "/collector_admin"
}

func (h *Handlers) ApproveUserHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok || session == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // Limit body to 1MB
	userID := r.FormValue("userID")
	if userID == "" {
		http.Error(w, "User ID required", http.StatusBadRequest)
		return
	}

	allUsers, err := h.Store.GetAllUsers(r.Context())
	if err != nil {
		slog.Error("Failed to retrieve users before approve", "error", err)
		http.Error(w, "Failed to retrieve users", http.StatusInternalServerError)
		return
	}
	var target *models.User
	for i := range allUsers {
		if allUsers[i].ID == userID {
			target = &allUsers[i]
			break
		}
	}
	if target == nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	if !sameOrgScope(session, target.OrgID) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if session.Role != "site_admin" && (target.Status != "pending" || target.Role != "collector") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	updates := []firestore.Update{
		{Path: "status", Value: "approved"},
	}
	if err := h.Store.UpdateUser(r.Context(), userID, updates); err != nil {
		slog.Error("Failed to approve user", "error", err, "userID", h.sanitize(userID)) // #nosec G706
		http.Error(w, "Failed to approve user", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, adminRedirectTarget(session), http.StatusSeeOther)
}

func (h *Handlers) RejectUserHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok || session == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // Limit body to 1MB
	userID := r.FormValue("userID")
	if userID == "" {
		http.Error(w, "User ID required", http.StatusBadRequest)
		return
	}

	allUsers, err := h.Store.GetAllUsers(r.Context())
	if err != nil {
		slog.Error("Failed to retrieve users before reject", "error", err)
		http.Error(w, "Failed to retrieve users", http.StatusInternalServerError)
		return
	}
	var target *models.User
	for i := range allUsers {
		if allUsers[i].ID == userID {
			target = &allUsers[i]
			break
		}
	}
	if target == nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	if target.Role == "site_admin" || !sameOrgScope(session, target.OrgID) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if session.Role != "site_admin" && (target.Status != "pending" || target.Role != "collector") {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if err := h.Store.DeleteUser(r.Context(), userID); err != nil {
		slog.Error("Failed to reject user", "error", err, "userID", h.sanitize(userID)) // #nosec G706
		http.Error(w, "Failed to reject user", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, adminRedirectTarget(session), http.StatusSeeOther)
}

type mediaDeleter interface {
	DeleteMedia(ctx context.Context, rawURL string) error
}

func (h *Handlers) DeleteSwarmHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // Limit body to 1MB
	swarmID := r.FormValue("swarmID")
	if swarmID == "" {
		http.Error(w, "Swarm ID required", http.StatusBadRequest)
		return
	}

	// Best-effort cleanup of referenced GCS media objects before removing the document.
	if deleter, ok := h.Store.(mediaDeleter); ok {
		if allSwarms, getErr := h.Store.GetAllSwarms(r.Context()); getErr == nil {
			for i := range allSwarms {
				if allSwarms[i].ID != swarmID {
					continue
				}
				for _, u := range allSwarms[i].ReportedMediaURLs {
					if dErr := deleter.DeleteMedia(r.Context(), u); dErr != nil {
						slog.Warn("Failed to delete swarm media object", "error", dErr, "swarmID", h.sanitize(swarmID)) // #nosec G706
					}
				}
				for _, u := range allSwarms[i].CapturedMediaURLs {
					if dErr := deleter.DeleteMedia(r.Context(), u); dErr != nil {
						slog.Warn("Failed to delete swarm media object", "error", dErr, "swarmID", h.sanitize(swarmID)) // #nosec G706
					}
				}
				break
			}
		}
	}

	if err := h.Store.DeleteSwarm(r.Context(), swarmID); err != nil {
		slog.Error("Failed to delete swarm", "error", err, "swarmID", h.sanitize(swarmID)) // #nosec G706
		http.Error(w, "Failed to delete swarm", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h *Handlers) PromoteUserHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // Limit body to 1MB
	userID := r.FormValue("userID")
	newRole := r.FormValue("role")

	if userID == "" || newRole == "" {
		http.Error(w, "User ID and role required", http.StatusBadRequest)
		return
	}

	validRoles := map[string]bool{
		"collector":       true,
		"collector_admin": true,
		"site_admin":      true,
	}
	if !validRoles[newRole] {
		http.Error(w, "Invalid role", http.StatusBadRequest)
		return
	}

	allUsers, err := h.Store.GetAllUsers(r.Context())
	if err != nil {
		slog.Error("Failed to retrieve users before promote", "error", err)
		http.Error(w, "Failed to retrieve users", http.StatusInternalServerError)
		return
	}
	var target *models.User
	for i := range allUsers {
		if allUsers[i].ID == userID {
			target = &allUsers[i]
			break
		}
	}
	if target == nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	if target.Status != "approved" {
		http.Error(w, "User must be approved before changing role", http.StatusConflict)
		return
	}

	updates := []firestore.Update{
		{Path: "role", Value: newRole},
		{Path: "token_version", Value: target.TokenVersion + 1},
	}
	if err := h.Store.UpdateUser(r.Context(), userID, updates); err != nil {
		slog.Error("Failed to promote user", "error", err, "userID", h.sanitize(userID), "newRole", h.sanitize(newRole)) // #nosec G706
		http.Error(w, "Failed to promote user", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (h *Handlers) CollectorAdminHandler(w http.ResponseWriter, r *http.Request) {
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok {
		slog.Error("Could not retrieve session from context")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	allUsers, err := h.Store.GetAllUsers(r.Context())
	if err != nil {
		slog.Error("Error getting all users for collector admin", "error", err)
		http.Error(w, "Failed to retrieve users", http.StatusInternalServerError)
		return
	}

	var pendingUsers []models.User
	var allCollectors []models.User
	for _, user := range allUsers {
		if !sameOrgScope(session, user.OrgID) {
			continue
		}
		switch user.Status {
		case "pending":
			pendingUsers = append(pendingUsers, user)
		case "approved":
			allCollectors = append(allCollectors, user)
		}
	}

	data := h.baseTemplateData("Collector Admin", session)
	data["PendingUsers"] = pendingUsers
	data["AllCollectors"] = allCollectors
	data["SettingsSaved"] = r.URL.Query().Get("saved") == "1"
	if h.OrgStore != nil && session.OrgID != "" {
		if allOrgs, orgErr := h.OrgStore.ListOrganizations(r.Context()); orgErr == nil {
			for i := range allOrgs {
				if allOrgs[i].ID == session.OrgID {
					data["Org"] = allOrgs[i]
					data["OrgHasLocalTerms"] = orgHasLocalTerms(&allOrgs[i])
					break
				}
			}
		}
	}
	err = h.Templates.ExecuteTemplate(w, "collector_admin.html", data)
	if err != nil {
		slog.Error("Error executing collector admin template", "error", err)
		http.Error(w, "Failed to parse collector admin template", http.StatusInternalServerError)
		return
	}
}
