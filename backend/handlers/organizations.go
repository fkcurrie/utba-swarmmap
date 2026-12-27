// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/orgs"
)

func (h *Handlers) regionHost(region string) string {
	if h.RegionHosts != nil {
		if host := strings.TrimRight(strings.TrimSpace(h.RegionHosts[region]), "/"); host != "" {
			return host
		}
	}
	return ""
}

// OrgSlugRedirectHandler redirects GET /c/{slug} to the organisation's regional host.
func (h *Handlers) OrgSlugRedirectHandler(w http.ResponseWriter, r *http.Request) {
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	if slug == "" {
		http.NotFound(w, r)
		return
	}
	if h.OrgStore == nil {
		http.Error(w, "Organisation registry not configured", http.StatusServiceUnavailable)
		return
	}
	org, err := h.OrgStore.GetOrganizationBySlug(r.Context(), slug)
	if err != nil {
		slog.Error("Failed to look up organization by slug", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if org == nil || org.Status == "suspended" {
		http.NotFound(w, r)
		return
	}
	target := "/?org=" + url.QueryEscape(org.Slug)
	if host := h.regionHost(org.DataRegion); host != "" {
		target = host + target
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// ListOrganizationsHandler returns verified non-PII organizations.
func (h *Handlers) ListOrganizationsHandler(w http.ResponseWriter, r *http.Request) {
	if h.OrgStore == nil {
		h.jsonError(w, "Organisation registry not configured", http.StatusServiceUnavailable)
		return
	}
	all, err := h.OrgStore.ListOrganizations(r.Context())
	if err != nil {
		slog.Error("Failed to list organizations", "error", err)
		h.jsonError(w, "Failed to list organizations", http.StatusInternalServerError)
		return
	}
	verified := make([]models.Organization, 0, len(all))
	for _, org := range all {
		if org.Status == "verified" {
			verified = append(verified, org)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(verified)
}

// RoutePreviewHandler returns the winning dataRegion and matchedOrgIDs for a lat/lng pair.
func (h *Handlers) RoutePreviewHandler(w http.ResponseWriter, r *http.Request) {
	if h.OrgStore == nil {
		h.jsonError(w, "Organisation registry not configured", http.StatusServiceUnavailable)
		return
	}
	lat, err := strconv.ParseFloat(r.URL.Query().Get("lat"), 64)
	if err != nil || lat < -90 || lat > 90 {
		h.jsonError(w, "Invalid lat parameter", http.StatusBadRequest)
		return
	}
	lng, err := strconv.ParseFloat(r.URL.Query().Get("lng"), 64)
	if err != nil || lng < -180 || lng > 180 {
		h.jsonError(w, "Invalid lng parameter", http.StatusBadRequest)
		return
	}
	all, err := h.OrgStore.ListOrganizations(r.Context())
	if err != nil {
		slog.Error("Failed to list organizations for route preview", "error", err)
		h.jsonError(w, "Failed to evaluate routing", http.StatusInternalServerError)
		return
	}
	res := orgs.MatchOrganizations(models.GeoPoint{Lat: lat, Lng: lng}, all)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}
