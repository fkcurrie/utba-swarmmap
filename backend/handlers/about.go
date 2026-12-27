// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"log/slog"
	"net/http"

	"github.com/fkcurrie/utba-swarmmap/releasenotes"
)

// AboutHandler renders the /about page with embedded release notes grouped by month.
func (h *Handlers) AboutHandler(w http.ResponseWriter, r *http.Request) {
	entries, err := releasenotes.Load()
	if err != nil {
		slog.Error("Failed to load release notes", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	groups := releasenotes.GroupByMonth(entries)
	data := map[string]interface{}{
		"Title":             "About",
		"Version":           h.Version,
		"BuildDate":         h.BuildDate,
		"User":              h.getSession(r),
		"FrontendAssetsURL": h.FrontendAssetsURL,
		"MapboxToken":       h.MapboxToken,
		"MonthGroups":       groups,
	}
	if err := h.Templates.ExecuteTemplate(w, "about.html", data); err != nil {
		slog.Error("Error executing about template", "error", err)
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
	}
}
