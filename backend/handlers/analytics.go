// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/fkcurrie/utba-swarmmap/analytics"
	"github.com/fkcurrie/utba-swarmmap/models"
)

// AnalyticsStorer persists and queries anonymous daily analytics counters.
type AnalyticsStorer interface {
	RecordAnalyticsEvent(ctx context.Context, evt analytics.EventRecord) error
	GetAnalyticsSummary(ctx context.Context, days int) (analytics.Summary, error)
}

type trackEventRequest struct {
	Type     string `json:"type"`
	Key      string `json:"key"`
	Referrer string `json:"referrer"`
}

// TrackEventHandler accepts allowlisted anonymous page_view and click beacons.
// Obvious bot User-Agents are ignored, and raw IPs are used strictly in memory
// for offline GeoLite2 lookup (never logged or saved).
func (h *Handlers) TrackEventHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, "Only POST method is allowed", http.StatusMethodNotAllowed)
		return
	}
	if analytics.IsBotUserAgent(r.UserAgent()) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ignored"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req trackEventRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.jsonError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	evtType := strings.TrimSpace(req.Type)
	evtKey := strings.TrimSpace(req.Key)
	var refCategory string
	switch evtType {
	case analytics.EventTypePageView:
		if !analytics.AllowedPages[evtKey] {
			h.jsonError(w, "Unknown page key", http.StatusBadRequest)
			return
		}
		refCategory = analytics.NormalizeReferrerCategory(req.Referrer)
	case analytics.EventTypeClick:
		if !analytics.AllowedClicks[evtKey] {
			h.jsonError(w, "Unknown click key", http.StatusBadRequest)
			return
		}
	default:
		h.jsonError(w, "Invalid event type", http.StatusBadRequest)
		return
	}

	if h.AnalyticsStore != nil {
		// Transient in-memory IP lookup only; raw IP is discarded immediately.
		geo := analytics.LookupFromRequest(r, h.GeoIPResolver, clientIP(r))
		evt := analytics.EventRecord{
			Type:     evtType,
			Key:      evtKey,
			Referrer: refCategory,
			Geo:      geo,
		}
		if err := h.AnalyticsStore.RecordAnalyticsEvent(r.Context(), evt); err != nil {
			slog.Warn("Failed to record analytics event", "error", err)
			h.jsonError(w, "Failed to record event", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// RequireAnalyticsAdmin allows either a site_admin session (/admin)
// or a Google OAuth platform-owner session (/platform).
// Must be wrapped by RequireAuth so SessionContextKey is populated.
func (h *Handlers) RequireAnalyticsAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := r.Context().Value(SessionContextKey).(*models.Session)
		if !ok || session == nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		isSiteAdmin := session.Role == "site_admin"
		isPlatformOwner := session.AuthProvider == "google" &&
			h.PlatformAdminEmails != nil &&
			h.PlatformAdminEmails[strings.ToLower(strings.TrimSpace(session.Username))]
		if !isSiteAdmin && !isPlatformOwner {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type analyticsAPIResponse struct {
	Range             string                 `json:"range"`
	Days              int                    `json:"days"`
	TotalUniqueVisits int64                  `json:"totalUniqueVisits"`
	DailyUniqueVisits map[string]int         `json:"dailyUniqueVisits"`
	GeoIPConfigured   bool                   `json:"geoIPConfigured"`
	Summary           analytics.Summary      `json:"summary"`
	ClickTotals       map[string]int64       `json:"clickTotals"`
	CollectorClicks   []analytics.NamedCount `json:"collectorClicks"`
	PublicClicks      []analytics.NamedCount `json:"publicClicks"`
}

var collectorClickKeys = map[string]bool{
	"claim_swarm":      true,
	"directions_click": true,
	"call_reporter":    true,
	"mark_captured":    true,
}

func parseAnalyticsRange(rangeStr string) (string, int) {
	switch strings.ToLower(strings.TrimSpace(rangeStr)) {
	case "24h":
		return "24h", 1
	case "30d":
		return "30d", 30
	case "60d":
		return "60d", 60
	case "6m":
		return "6m", 180
	case "12m":
		return "12m", 365
	default:
		return "7d", 7
	}
}

// AnalyticsAPIHandler returns combined unique visit counts and anonymous page/click/geo breakdowns.
func (h *Handlers) AnalyticsAPIHandler(w http.ResponseWriter, r *http.Request) {
	rangeKey, days := parseAnalyticsRange(r.URL.Query().Get("range"))

	visits := map[string]int{}
	if h.Store != nil {
		var err error
		visits, err = h.Store.GetVisitCounts(r.Context(), days)
		if err != nil {
			slog.Error("Error getting visit counts for analytics", "error", err) // #nosec G706
			h.jsonError(w, "Failed to retrieve visit data", http.StatusInternalServerError)
			return
		}
	}
	var totalVisits int64
	for _, c := range visits {
		totalVisits += int64(c)
	}

	summary := analytics.Summary{
		DailyPageViews: map[string]int64{},
		Pages:          []analytics.NamedCount{},
		Clicks:         []analytics.NamedCount{},
		Referrers:      []analytics.NamedCount{},
		Countries:      []analytics.NamedCount{},
		Regions:        []analytics.NamedCount{},
		Cities:         []analytics.NamedCount{},
		ISPs:           []analytics.NamedCount{},
	}
	if h.AnalyticsStore != nil {
		var err error
		summary, err = h.AnalyticsStore.GetAnalyticsSummary(r.Context(), days)
		if err != nil {
			slog.Error("Error getting analytics summary", "error", err) // #nosec G706
			h.jsonError(w, "Failed to retrieve analytics data", http.StatusInternalServerError)
			return
		}
	}

	clickTotals := make(map[string]int64, len(summary.Clicks))
	publicClicks := make([]analytics.NamedCount, 0, len(summary.Clicks))
	collectorClicks := make([]analytics.NamedCount, 0, 4)
	for _, item := range summary.Clicks {
		clickTotals[item.Label] = item.Count
		if collectorClickKeys[item.Label] {
			collectorClicks = append(collectorClicks, item)
		} else {
			publicClicks = append(publicClicks, item)
		}
	}

	resp := analyticsAPIResponse{
		Range:             rangeKey,
		Days:              days,
		TotalUniqueVisits: totalVisits,
		DailyUniqueVisits: visits,
		GeoIPConfigured:   h.GeoIPResolver != nil,
		Summary:           summary,
		ClickTotals:       clickTotals,
		PublicClicks:      publicClicks,
		CollectorClicks:   collectorClicks,
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		slog.Error("Error encoding analytics JSON", "error", err) // #nosec G706
	}
}
