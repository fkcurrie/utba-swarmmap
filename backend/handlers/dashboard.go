// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"log/slog"
	"net/http"
	"sort"

	"github.com/fkcurrie/utba-swarmmap/models"
)

// CollectorOption describes an approved catcher eligible for admin dispatch.
type CollectorOption struct {
	ID          string
	DisplayName string
	Email       string
	OrgID       string
}

func (h *Handlers) DashboardHandler(w http.ResponseWriter, r *http.Request) {
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok {
		slog.Error("Could not retrieve session from context")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	allSwarms, err := h.Store.GetAllSwarms(r.Context())
	if err != nil {
		slog.Error("Error getting all swarms for dashboard", "error", err)
		http.Error(w, "Failed to retrieve swarms", http.StatusInternalServerError)
		return
	}

	// Determine navigation options based on role
	showCollectorAdmin := session.Role == "collector_admin" || session.Role == "site_admin"
	showSiteAdmin := session.Role == "site_admin"

	availableSwarms := []models.SwarmReport{}
	assignedSwarms := []models.SwarmReport{}
	teamSwarms := []models.SwarmReport{}

	for _, swarm := range allSwarms {
		if !sameOrgScope(session, swarm.OrgID) {
			continue
		}
		if swarm.AssignedCollectorID == session.UserID {
			assignedSwarms = append(assignedSwarms, swarm)
		} else if swarm.AssignedCollectorID == "" && (swarm.Status == "Reported" || swarm.Status == "Verified") {
			availableSwarms = append(availableSwarms, swarm)
		} else if showCollectorAdmin && swarm.AssignedCollectorID != "" && (swarm.Status == "Reported" || swarm.Status == "Claimed" || swarm.Status == "Verified") {
			teamSwarms = append(teamSwarms, swarm)
		}
	}

	dispatchOptions := map[string][]CollectorOption{}
	if showCollectorAdmin {
		users, userErr := h.Store.GetAllUsers(r.Context())
		if userErr != nil {
			slog.Warn("Error getting users for dispatch dropdown", "error", userErr)
		} else {
			eligible := make([]CollectorOption, 0, len(users))
			for _, u := range users {
				if u.Status != "approved" {
					continue
				}
				if u.Role != "collector" && u.Role != "collector_admin" && u.Role != "site_admin" {
					continue
				}
				if !sameOrgScope(session, u.OrgID) {
					continue
				}
				display := u.Name
				if display == "" {
					display = u.Email
				}
				eligible = append(eligible, CollectorOption{
					ID:          u.ID,
					DisplayName: display,
					Email:       u.Email,
					OrgID:       u.OrgID,
				})
			}
			sort.Slice(eligible, func(i, j int) bool {
				return eligible[i].DisplayName < eligible[j].DisplayName
			})
			filterForOrg := func(orgID string) []CollectorOption {
				opts := make([]CollectorOption, 0, len(eligible))
				for _, opt := range eligible {
					if orgID == "" || opt.OrgID == orgID {
						opts = append(opts, opt)
					}
				}
				return opts
			}
			for _, swarm := range availableSwarms {
				if opts := filterForOrg(swarm.OrgID); len(opts) > 0 {
					dispatchOptions[swarm.ID] = opts
				}
			}
			for _, swarm := range teamSwarms {
				if opts := filterForOrg(swarm.OrgID); len(opts) > 0 {
					dispatchOptions[swarm.ID] = opts
				}
			}
		}
	}

	err = h.Templates.ExecuteTemplate(w, "dashboard.html", map[string]interface{}{
		"Title":              "Dashboard",
		"Version":            h.Version,
		"BuildDate":          h.BuildDate,
		"User":               session,
		"AvailableSwarms":    availableSwarms,
		"AssignedSwarms":     assignedSwarms,
		"TeamSwarms":         teamSwarms,
		"DispatchOptions":    dispatchOptions,
		"ShowCollectorAdmin": showCollectorAdmin,
		"ShowSiteAdmin":      showSiteAdmin,
		"FrontendAssetsURL":  h.FrontendAssetsURL,
		"MapboxToken":        h.MapboxToken,
	})
	if err != nil {
		slog.Error("Error executing dashboard template", "error", err)
		http.Error(w, "Failed to parse dashboard template", http.StatusInternalServerError)
		return
	}
}
