// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/orgs"
)

const minHeatmapKAnonymity = 3

// HeatmapStatsHandler serves zero-PII, k-anonymised (k >= 3) regional/world swarm counts
// built exclusively from coarse geohash-4 swarm_aggregates cells.
func (h *Handlers) HeatmapStatsHandler(w http.ResponseWriter, r *http.Request) {
	days := 30
	if raw := r.URL.Query().Get("days"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 365 {
			days = parsed
		}
	}

	sinceDay := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	var rawCells []models.SwarmAggregateCell
	if h.AggregateStore != nil {
		var err error
		rawCells, err = h.AggregateStore.ListSwarmAggregates(r.Context(), sinceDay)
		if err != nil {
			slog.Error("Failed to list swarm aggregates", "error", err)
			h.jsonError(w, "Failed to load heatmap statistics", http.StatusInternalServerError)
			return
		}
	}

	totals := make(map[string]*models.HeatmapCell)
	for _, c := range rawCells {
		if len(c.Geohash4) != 4 {
			continue
		}
		lat, lng, ok := orgs.DecodeGeohashCenter(c.Geohash4)
		if !ok {
			continue
		}
		entry, exists := totals[c.Geohash4]
		if !exists {
			entry = &models.HeatmapCell{Geohash4: c.Geohash4, Lat: lat, Lng: lng}
			totals[c.Geohash4] = entry
		}
		entry.Reported += c.Reported
		entry.Captured += c.Captured
		entry.Total = entry.Reported + entry.Captured
	}

	// Enforce k-anonymity suppression so lone rural reports cannot be singled out.
	cells := make([]models.HeatmapCell, 0, len(totals))
	for _, entry := range totals {
		if entry.Total >= minHeatmapKAnonymity {
			cells = append(cells, *entry)
		}
	}
	sort.Slice(cells, func(i, j int) bool { return cells[i].Geohash4 < cells[j].Geohash4 })

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=900")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"days":       days,
		"kThreshold": minHeatmapKAnonymity,
		"precision":  4,
		"cells":      cells,
	})
}
