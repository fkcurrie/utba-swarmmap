// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"encoding/json"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/orgs"
	"github.com/google/uuid"
)

var (
	orgSlugRegex     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,48}[a-z0-9]$`)
	countryCodeRegex = regexp.MustCompile(`^[A-Z]{2}$`)
	allowedRegions   = map[string]bool{"nam": true, "eur": true, "apj": true}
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
	target := "/map?org=" + url.QueryEscape(org.Slug)
	if host := h.regionHost(org.DataRegion); host != "" {
		target = host + target
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// PublicOrganization omits coordinator PII (contactEmail) from public directory responses.
type PublicOrganization struct {
	ID               string              `json:"id"`
	Slug             string              `json:"slug"`
	Name             string              `json:"name"`
	OrgType          string              `json:"orgType"`
	Status           string              `json:"status"`
	IsTest           bool                `json:"isTest,omitempty"`
	DataRegion       string              `json:"dataRegion"`
	PreferredCountry string              `json:"preferredCountry,omitempty"`
	DisableGlobalAI  bool                `json:"disableGlobalAI,omitempty"`
	DefaultCenter    models.GeoPoint     `json:"defaultCenter"`
	DefaultZoom      int                 `json:"defaultZoom"`
	Timezone         string              `json:"timezone"`
	Locale           string              `json:"locale"`
	UnitSystem       string              `json:"unitSystem"`
	RetentionDays    int                 `json:"retentionDays"`
	ServiceArea      models.ServiceArea  `json:"serviceArea"`
	FeatureFlags     map[string]bool     `json:"featureFlags,omitempty"`
	IntakeConfig     models.IntakeConfig `json:"intakeConfig,omitempty"`
	SchemaVersion    int                 `json:"schemaVersion"`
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
	verified := make([]PublicOrganization, 0, len(all))
	for _, org := range all {
		if org.Status == "verified" && !org.IsTest {
			verified = append(verified, PublicOrganization{
				ID:               org.ID,
				Slug:             org.Slug,
				Name:             org.Name,
				OrgType:          org.OrgType,
				Status:           org.Status,
				IsTest:           org.IsTest,
				DataRegion:       org.DataRegion,
				PreferredCountry: org.PreferredCountry,
				DisableGlobalAI:  org.DisableGlobalAI,
				DefaultCenter:    org.DefaultCenter,
				DefaultZoom:      org.DefaultZoom,
				Timezone:         org.Timezone,
				Locale:           org.Locale,
				UnitSystem:       org.UnitSystem,
				RetentionDays:    org.RetentionDays,
				ServiceArea:      org.ServiceArea,
				FeatureFlags:     org.FeatureFlags,
				IntakeConfig:     org.IntakeConfig,
				SchemaVersion:    org.SchemaVersion,
			})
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
	includeTest := strings.EqualFold(r.URL.Query().Get("includeTest"), "true")
	filtered := make([]models.Organization, 0, len(all))
	for _, org := range all {
		if org.IsTest && !includeTest {
			continue
		}
		filtered = append(filtered, org)
	}
	res := orgs.MatchOrganizations(models.GeoPoint{Lat: lat, Lng: lng}, filtered)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

type applyOrganizationRequest struct {
	Slug                string              `json:"slug"`
	Name                string              `json:"name"`
	OrgType             string              `json:"orgType"`
	DataRegion          string              `json:"dataRegion"`
	PreferredCountry    string              `json:"preferredCountry"`
	RequestLocalHosting bool                `json:"requestLocalHosting"`
	Website             string              `json:"website"`
	TermsURL            string              `json:"termsURL"`
	DisableGlobalAI     bool                `json:"disableGlobalAI"`
	ContactEmail        string              `json:"contactEmail"`
	Lat                 float64             `json:"lat"`
	Lng                 float64             `json:"lng"`
	RadiusKm            float64             `json:"radiusKm"`
	Timezone            string              `json:"timezone"`
	Locale              string              `json:"locale"`
	UnitSystem          string              `json:"unitSystem"`
	IntakeConfig        models.IntakeConfig `json:"intakeConfig"`
	TurnstileToken      string              `json:"turnstileToken"`
}

// ApplyOrganizationHandler accepts a public onboarding request for a new club/organisation
// and creates it with status "pending" for verification in /platform.
func (h *Handlers) ApplyOrganizationHandler(w http.ResponseWriter, r *http.Request) {
	if h.OrgStore == nil {
		h.jsonError(w, "Organisation registry not configured", http.StatusServiceUnavailable)
		return
	}
	var req applyOrganizationRequest
	var termsFileHeader *multipart.FileHeader
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, maxClubTermsUploadBytes+256<<10)
		if err := r.ParseMultipartForm(maxClubTermsUploadBytes + 256<<10); err != nil { // #nosec G120 -- bounded by http.MaxBytesReader above
			h.jsonError(w, "Invalid form upload (max 2 MB)", http.StatusBadRequest)
			return
		}
		latVal, _ := strconv.ParseFloat(r.FormValue("lat"), 64)
		lngVal, _ := strconv.ParseFloat(r.FormValue("lng"), 64)
		radVal, _ := strconv.ParseFloat(r.FormValue("radiusKm"), 64)
		req = applyOrganizationRequest{
			Slug:                r.FormValue("slug"),
			Name:                r.FormValue("name"),
			OrgType:             r.FormValue("orgType"),
			DataRegion:          r.FormValue("dataRegion"),
			PreferredCountry:    r.FormValue("preferredCountry"),
			RequestLocalHosting: r.FormValue("requestLocalHosting") == "true" || r.FormValue("requestLocalHosting") == "on",
			Website:             r.FormValue("website"),
			TermsURL:            r.FormValue("termsURL"),
			DisableGlobalAI:     r.FormValue("disableGlobalAI") == "true" || r.FormValue("disableGlobalAI") == "on",
			ContactEmail:        r.FormValue("contactEmail"),
			Lat:                 latVal,
			Lng:                 lngVal,
			RadiusKm:            radVal,
			Timezone:            r.FormValue("timezone"),
			Locale:              r.FormValue("locale"),
			UnitSystem:          r.FormValue("unitSystem"),
			TurnstileToken:      r.FormValue("turnstileToken"),
		}
		if r.MultipartForm != nil && len(r.MultipartForm.File["termsFile"]) > 0 {
			termsFileHeader = r.MultipartForm.File["termsFile"][0]
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			h.jsonError(w, "Invalid JSON payload", http.StatusBadRequest)
			return
		}
	}

	if h.TurnstileVerifier != nil {
		ok, err := h.TurnstileVerifier.Verify(r.Context(), req.TurnstileToken, clientIP(r))
		if err != nil {
			slog.Error("Turnstile verification error", "error", err)
			h.jsonError(w, "Challenge verification unavailable", http.StatusBadGateway)
			return
		}
		if !ok {
			h.jsonError(w, "Challenge verification failed", http.StatusForbidden)
			return
		}
	}

	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if !orgSlugRegex.MatchString(slug) {
		h.jsonError(w, "Invalid slug (4-50 lowercase letters, numbers, hyphens)", http.StatusBadRequest)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 120 {
		h.jsonError(w, "Invalid organisation name", http.StatusBadRequest)
		return
	}
	preferredCountry := strings.ToUpper(strings.TrimSpace(req.PreferredCountry))
	if preferredCountry != "" && !countryCodeRegex.MatchString(preferredCountry) {
		h.jsonError(w, "Invalid preferredCountry (must be a 2-letter ISO code)", http.StatusBadRequest)
		return
	}
	region := strings.ToLower(strings.TrimSpace(req.DataRegion))
	if region == "" && preferredCountry != "" {
		spec, _ := orgs.ResolveCountryResidency(preferredCountry)
		region = spec.FallbackPod
	}
	if !allowedRegions[region] {
		h.jsonError(w, "Invalid dataRegion (must be nam, eur, or apj)", http.StatusBadRequest)
		return
	}
	website := strings.TrimSpace(req.Website)
	if website != "" {
		if len(website) > 200 {
			h.jsonError(w, "Invalid website URL (max 200 characters)", http.StatusBadRequest)
			return
		}
		parsedURL, urlErr := url.Parse(website)
		if urlErr != nil || (parsedURL.Scheme != "https" && parsedURL.Scheme != "http") || parsedURL.Host == "" {
			h.jsonError(w, "Invalid website URL (must start with https:// or http://)", http.StatusBadRequest)
			return
		}
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(req.ContactEmail))
	if err != nil || addr.Address == "" {
		h.jsonError(w, "Invalid contactEmail", http.StatusBadRequest)
		return
	}
	if req.Lat < -90 || req.Lat > 90 || req.Lng < -180 || req.Lng > 180 {
		h.jsonError(w, "Invalid coordinates", http.StatusBadRequest)
		return
	}
	if req.RadiusKm <= 0 || req.RadiusKm > 1000 {
		h.jsonError(w, "Invalid radiusKm (must be between 0 and 1000)", http.StatusBadRequest)
		return
	}
	existing, err := h.OrgStore.GetOrganizationBySlug(r.Context(), slug)
	if err != nil {
		slog.Error("Failed checking existing org slug", "error", err)
		h.jsonError(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if existing != nil {
		h.jsonError(w, "Organisation slug already exists", http.StatusConflict)
		return
	}

	unitSystem := strings.ToLower(strings.TrimSpace(req.UnitSystem))
	if unitSystem != "imperial" {
		unitSystem = "metric"
	}
	locale := strings.TrimSpace(req.Locale)
	if locale == "" {
		locale = "en"
	}
	tz := strings.TrimSpace(req.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	orgType := strings.TrimSpace(req.OrgType)
	if orgType == "" {
		orgType = "Club"
	}

	termsURL, termsURLErr := validateClubTermsURL(req.TermsURL)
	if termsURLErr != nil {
		h.jsonError(w, termsURLErr.Error(), http.StatusBadRequest)
		return
	}
	var termsText, termsFileName, termsDocURL string
	var termsIsPDF bool
	if termsFileHeader != nil {
		var fErr error
		termsText, termsFileName, termsIsPDF, fErr = processClubTermsFile(termsFileHeader)
		if fErr != nil {
			h.jsonError(w, fErr.Error(), http.StatusBadRequest)
			return
		}
		if termsIsPDF {
			if h.Store == nil {
				h.jsonError(w, "Document storage unavailable — please provide an https:// link or upload a .txt/.md file instead", http.StatusServiceUnavailable)
				return
			}
			upURL, upErr := h.uploadClubTermsPDF(r.Context(), slug, termsFileHeader)
			if upErr != nil {
				slog.Error("Failed to upload club terms PDF during onboarding", "error", upErr)
				h.jsonError(w, "Failed to upload terms PDF", http.StatusInternalServerError)
				return
			}
			termsDocURL = upURL
		}
		termsURL = ""
	}
	var termsUpdatedAt time.Time
	if termsURL != "" || termsText != "" || termsDocURL != "" {
		termsUpdatedAt = time.Now().UTC()
	}

	org := models.Organization{
		ID:                  "org-" + uuid.NewString(),
		Slug:                slug,
		Name:                name,
		OrgType:             orgType,
		Status:              "pending",
		DataRegion:          region,
		PreferredCountry:    preferredCountry,
		RequestLocalHosting: req.RequestLocalHosting,
		Website:             website,
		DisableGlobalAI:     req.DisableGlobalAI,
		DefaultCenter:       models.GeoPoint{Lat: req.Lat, Lng: req.Lng},
		DefaultZoom:         11,
		Timezone:            tz,
		Locale:              locale,
		UnitSystem:          unitSystem,
		RetentionDays:       30,
		ServiceArea: models.ServiceArea{
			Type:     "radius",
			Center:   models.GeoPoint{Lat: req.Lat, Lng: req.Lng},
			RadiusKm: req.RadiusKm,
		},
		ContactEmail:   strings.ToLower(addr.Address),
		TermsURL:       termsURL,
		TermsText:      termsText,
		TermsFileName:  termsFileName,
		TermsDocURL:    termsDocURL,
		TermsUpdatedAt: termsUpdatedAt,
		IntakeConfig:   req.IntakeConfig,
		SchemaVersion:  1,
	}
	if err := h.OrgStore.UpsertOrganization(r.Context(), org); err != nil {
		slog.Error("Failed to create pending organization", "error", err)
		h.jsonError(w, "Failed to submit application", http.StatusInternalServerError)
		return
	}

	resSpec, _ := orgs.ResolveCountryResidency(preferredCountry)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(struct {
		models.Organization
		ResolvedResidency orgs.CountryRegionSpec `json:"resolvedResidency"`
	}{
		Organization:      org,
		ResolvedResidency: resSpec,
	})
}

// ListResidencyCountriesHandler returns the supported country-to-GCP-region residency registry.
func (h *Handlers) ListResidencyCountriesHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(orgs.ListCountryResidencySpecs())
}

// OrgIntakeConfigHandler returns the non-PII intake configuration for a verified organisation.
func (h *Handlers) OrgIntakeConfigHandler(w http.ResponseWriter, r *http.Request) {
	if h.OrgStore == nil {
		h.jsonError(w, "Organisation registry not configured", http.StatusServiceUnavailable)
		return
	}
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	org, err := h.OrgStore.GetOrganizationBySlug(r.Context(), slug)
	if err != nil {
		slog.Error("Failed to fetch organization intake config", "error", err)
		h.jsonError(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if org == nil || org.Status != "verified" {
		h.jsonError(w, "Organisation not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"slug":             org.Slug,
		"name":             org.Name,
		"dataRegion":       org.DataRegion,
		"preferredCountry": org.PreferredCountry,
		"disableGlobalAI":  org.DisableGlobalAI,
		"locale":           org.Locale,
		"timezone":         org.Timezone,
		"unitSystem":       org.UnitSystem,
		"intakeConfig":     org.IntakeConfig,
	})
}
