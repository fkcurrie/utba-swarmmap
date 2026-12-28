// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"log/slog"
	"net/http"

	"github.com/fkcurrie/utba-swarmmap/releasenotes"
)

// AboutHandler renders the /about page describing Bee Swarm Map, how it works,
// privacy defaults, open-source self-hosting, and how to get in touch.
func (h *Handlers) AboutHandler(w http.ResponseWriter, r *http.Request) {
	data := h.baseTemplateData("About", h.getSession(r))
	if err := h.Templates.ExecuteTemplate(w, "about.html", data); err != nil {
		slog.Error("Error executing about template", "error", err)
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
	}
}

// ChangelogHandler renders the /changelog page with embedded release notes grouped by month.
func (h *Handlers) ChangelogHandler(w http.ResponseWriter, r *http.Request) {
	entries, err := releasenotes.Load()
	if err != nil {
		slog.Error("Failed to load release notes", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	groups := releasenotes.GroupByMonth(entries)
	data := h.baseTemplateData("Changelog", h.getSession(r))
	data["MonthGroups"] = groups
	if err := h.Templates.ExecuteTemplate(w, "changelog.html", data); err != nil {
		slog.Error("Error executing changelog template", "error", err)
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
	}
}
