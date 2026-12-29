// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

type swarmListViewItem struct {
	models.SwarmReport
	MediaURLsJSON string
}

func (h *Handlers) SwarmListHandler(w http.ResponseWriter, r *http.Request) {
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok {
		slog.Error("Could not retrieve session from context")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	swarms, err := h.SwarmService.GetSwarms(r.Context(), "", session)
	if err != nil {
		slog.Error("Failed to retrieve swarms", "error", err)
		http.Error(w, "Failed to retrieve swarms", http.StatusInternalServerError)
		return
	}

	now := time.Now().UTC()
	items := make([]swarmListViewItem, 0, len(swarms))
	for i := range swarms {
		swarms[i].ReportedMediaURLs = h.signMediaURLs(swarms[i].ReportedMediaURLs, now)
		swarms[i].CapturedMediaURLs = h.signMediaURLs(swarms[i].CapturedMediaURLs, now)
		mediaJSON := "[]"
		if len(swarms[i].ReportedMediaURLs) > 0 {
			if b, jErr := json.Marshal(swarms[i].ReportedMediaURLs); jErr == nil {
				mediaJSON = string(b)
			}
		}
		items = append(items, swarmListViewItem{
			SwarmReport:   swarms[i],
			MediaURLsJSON: mediaJSON,
		})
	}

	data := h.baseTemplateData("Swarm List", session)
	data["Swarms"] = items
	err = h.Templates.ExecuteTemplate(w, "swarmlist.html", data)
	if err != nil {
		slog.Error("Error executing swarm list template", "error", err)
		http.Error(w, "Failed to render swarm list", http.StatusInternalServerError)
		return
	}
}

func (h *Handlers) CollectorsMapHandler(w http.ResponseWriter, r *http.Request) {
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok {
		// This should not happen if RequireAuth is used, but as a safeguard:
		slog.Error("Could not retrieve session from context")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	data := h.baseTemplateData("Collectors Map", session)

	err := h.Templates.ExecuteTemplate(w, "collectors_map.html", data)
	if err != nil {
		slog.Error("Error executing collectors_map.html template", "error", err)
		http.Error(w, "Failed to render collector map", http.StatusInternalServerError)
		return
	}
}
