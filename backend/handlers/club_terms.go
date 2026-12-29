// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/mail"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fkcurrie/utba-swarmmap/models"
)

const (
	maxClubTermsUploadBytes = 2 << 20 // 2 MB
	maxClubTermsTextBytes   = 64 << 10
	maxClubTermsURLLen      = 300
)

// validateClubTermsURL accepts only empty or https:// URLs with a valid host.
func validateClubTermsURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxClubTermsURLLen {
		return "", fmt.Errorf("club terms URL must be %d characters or fewer", maxClubTermsURLLen)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("club terms URL must start with https://")
	}
	return u.String(), nil
}

// processClubTermsFile reads a .txt/.md file into safe plain text or validates a PDF upload.
// Returns (termsText, fileName, isPDF, error).
func processClubTermsFile(fh *multipart.FileHeader) (string, string, bool, error) {
	if fh == nil {
		return "", "", false, nil
	}
	if fh.Size > maxClubTermsUploadBytes {
		return "", "", false, fmt.Errorf("club terms document must be 2 MB or smaller")
	}
	ext := strings.ToLower(filepath.Ext(fh.Filename))
	baseName := filepath.Base(fh.Filename)
	switch ext {
	case ".txt", ".md":
		f, err := fh.Open()
		if err != nil {
			return "", "", false, fmt.Errorf("could not read uploaded terms file")
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, maxClubTermsTextBytes+1))
		if err != nil {
			return "", "", false, fmt.Errorf("could not read uploaded terms file")
		}
		if len(data) > maxClubTermsTextBytes {
			return "", "", false, fmt.Errorf("text/markdown terms file must be 64 KB or smaller")
		}
		if !utf8.Valid(data) {
			return "", "", false, fmt.Errorf("text/markdown terms file must be valid UTF-8")
		}
		return strings.TrimSpace(string(data)), baseName, false, nil
	case ".pdf":
		f, err := fh.Open()
		if err != nil {
			return "", "", false, fmt.Errorf("could not read uploaded PDF file")
		}
		defer f.Close()
		header := make([]byte, 5)
		n, _ := io.ReadFull(f, header)
		if n < 4 || string(header[:4]) != "%PDF" {
			return "", "", false, fmt.Errorf("uploaded PDF file is not a valid PDF document")
		}
		return "", baseName, true, nil
	default:
		return "", "", false, fmt.Errorf("club terms file must be a .pdf, .txt, or .md document")
	}
}

type clubTermsPDFUploader interface {
	UploadClubTermsPDF(ctx context.Context, slug string, file io.Reader) (string, error)
}

func (h *Handlers) uploadClubTermsPDF(ctx context.Context, slug string, fh *multipart.FileHeader) (string, error) {
	uploader, ok := h.Store.(clubTermsPDFUploader)
	if !ok || uploader == nil {
		return "", fmt.Errorf("storage unavailable")
	}
	f, err := fh.Open()
	if err != nil {
		return "", fmt.Errorf("could not open uploaded PDF file: %w", err)
	}
	defer f.Close()
	return uploader.UploadClubTermsPDF(ctx, slug, io.LimitReader(f, maxClubTermsUploadBytes))
}

func orgHasLocalTerms(org *models.Organization) bool {
	if org == nil {
		return false
	}
	return strings.TrimSpace(org.TermsURL) != "" ||
		strings.TrimSpace(org.TermsText) != "" ||
		strings.TrimSpace(org.TermsDocURL) != ""
}

// OrgTermsHandler serves GET /c/{slug}/terms safely (https:// redirect, escaped plain text, or PDF link).
func (h *Handlers) OrgTermsHandler(w http.ResponseWriter, r *http.Request) {
	slug := strings.ToLower(strings.TrimSpace(r.PathValue("slug")))
	if slug == "" || h.OrgStore == nil {
		h.renderMessagePageWithStatus(w, http.StatusNotFound, "Club Terms Not Found", "This club does not have separate local terms published. See the standard Terms of Use instead.", "/terms", "View Terms of Use")
		return
	}
	org, err := h.OrgStore.GetOrganizationBySlug(r.Context(), slug)
	if err != nil {
		slog.Error("Failed to look up organization terms", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if org == nil || org.Status == "suspended" || !orgHasLocalTerms(org) {
		h.renderMessagePageWithStatus(w, http.StatusNotFound, "Club Terms Not Found", "This club uses the standard Terms of Use and has not uploaded separate local terms yet.", "/terms", "View Terms of Use")
		return
	}
	if u, uErr := validateClubTermsURL(org.TermsURL); uErr == nil && u != "" {
		http.Redirect(w, r, u, http.StatusSeeOther) // #nosec G710 -- intentional redirect to validated https:// club terms URL
		return
	}
	data := h.baseTemplateData(org.Name+" — Local Terms", h.getSession(r))
	data["OrgName"] = org.Name
	data["OrgSlug"] = org.Slug
	data["TermsText"] = org.TermsText
	data["TermsFileName"] = org.TermsFileName
	if org.TermsDocURL != "" {
		signed := h.signMediaURLs([]string{org.TermsDocURL}, time.Now().UTC())
		if len(signed) > 0 {
			data["TermsDocURL"] = signed[0]
		}
	}
	if !org.TermsUpdatedAt.IsZero() {
		data["TermsUpdatedAt"] = org.TermsUpdatedAt.UTC().Format("2006-01-02")
	}
	if err := h.Templates.ExecuteTemplate(w, "club_terms.html", data); err != nil {
		slog.Error("Error rendering club_terms.html", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}

// UpdateClubSettingsHandler allows a club's collector_admin (or site_admin) to update club settings and local terms.
func (h *Handlers) UpdateClubSettingsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.OrgStore == nil {
		http.Error(w, "Organisation registry not configured", http.StatusServiceUnavailable)
		return
	}
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok || session == nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxClubTermsUploadBytes+512<<10)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		if err := r.ParseMultipartForm(maxClubTermsUploadBytes + 512<<10); err != nil { // #nosec G120 -- bounded by http.MaxBytesReader above
			h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Upload Too Large", "Club settings upload must be 2 MB or smaller.", "/collector_admin", "Back to Club Admin")
			return
		}
	}

	targetOrgID := strings.TrimSpace(r.FormValue("orgID"))
	if session.Role != "site_admin" {
		targetOrgID = session.OrgID
	}
	if targetOrgID == "" || !sameOrgScope(session, targetOrgID) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	allOrgs, err := h.OrgStore.ListOrganizations(r.Context())
	if err != nil {
		slog.Error("Failed to list organizations for settings update", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	var org *models.Organization
	for i := range allOrgs {
		if allOrgs[i].ID == targetOrgID {
			copyOrg := allOrgs[i]
			org = &copyOrg
			break
		}
	}
	if org == nil {
		http.NotFound(w, r)
		return
	}

	if emailRaw := strings.TrimSpace(r.FormValue("contactEmail")); emailRaw != "" {
		addr, addrErr := mail.ParseAddress(emailRaw)
		if addrErr != nil || addr.Address == "" {
			h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Invalid Email", "Please enter a valid coordinator email address.", "/collector_admin", "Back to Club Admin")
			return
		}
		org.ContactEmail = strings.ToLower(addr.Address)
	}
	if websiteRaw := strings.TrimSpace(r.FormValue("website")); websiteRaw != "" {
		u, uErr := url.Parse(websiteRaw)
		if uErr != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(websiteRaw) > 200 {
			h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Invalid Website", "Website URL must start with https:// or http:// (max 200 characters).", "/collector_admin", "Back to Club Admin")
			return
		}
		org.Website = websiteRaw
	} else if r.Form.Has("website") {
		org.Website = ""
	}
	if radStr := strings.TrimSpace(r.FormValue("radiusKm")); radStr != "" {
		rad, rErr := strconv.ParseFloat(radStr, 64)
		if rErr != nil || rad < 1 || rad > 1000 {
			h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Invalid Radius", "Coverage radius must be between 1 and 1000 km.", "/collector_admin", "Back to Club Admin")
			return
		}
		org.ServiceArea.RadiusKm = rad
	}
	if retStr := strings.TrimSpace(r.FormValue("retentionDays")); retStr != "" {
		ret, rErr := strconv.Atoi(retStr)
		if rErr != nil || ret < 7 || ret > 365 {
			h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Invalid Retention Period", "Retention days must be between 7 and 365.", "/collector_admin", "Back to Club Admin")
			return
		}
		org.RetentionDays = ret
	}
	if r.Form.Has("disableGlobalAI_present") {
		org.DisableGlobalAI = r.FormValue("disableGlobalAI") == "on" || r.FormValue("disableGlobalAI") == "true"
	}

	if r.FormValue("clearTerms") == "on" {
		org.TermsURL = ""
		org.TermsText = ""
		org.TermsFileName = ""
		org.TermsDocURL = ""
		org.TermsUpdatedAt = time.Time{}
	} else {
		if termsURLRaw, present := r.Form["termsURL"]; present {
			validURL, urlErr := validateClubTermsURL(termsURLRaw[0])
			if urlErr != nil {
				h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Invalid Terms URL", urlErr.Error(), "/collector_admin", "Back to Club Admin")
				return
			}
			if validURL != "" {
				org.TermsURL = validURL
				org.TermsText = ""
				org.TermsDocURL = ""
				org.TermsFileName = ""
				org.TermsUpdatedAt = time.Now().UTC()
			}
		}
		if r.MultipartForm != nil && len(r.MultipartForm.File["termsFile"]) > 0 {
			fh := r.MultipartForm.File["termsFile"][0]
			text, baseName, isPDF, fErr := processClubTermsFile(fh)
			if fErr != nil {
				h.renderMessagePageWithStatus(w, http.StatusBadRequest, "Invalid Terms File", fErr.Error(), "/collector_admin", "Back to Club Admin")
				return
			}
			if isPDF {
				if h.Store == nil {
					h.renderMessagePageWithStatus(w, http.StatusServiceUnavailable, "Storage Unavailable", "Document storage is not configured on this server.", "/collector_admin", "Back to Club Admin")
					return
				}
				uploadedURL, upErr := h.uploadClubTermsPDF(r.Context(), org.Slug, fh)
				if upErr != nil {
					slog.Error("Failed to upload club terms PDF", "error", upErr)
					h.renderMessagePageWithStatus(w, http.StatusInternalServerError, "Upload Failed", "Could not save the uploaded PDF document.", "/collector_admin", "Back to Club Admin")
					return
				}
				org.TermsDocURL = uploadedURL
				org.TermsText = ""
			} else {
				org.TermsText = text
				org.TermsDocURL = ""
			}
			org.TermsURL = ""
			org.TermsFileName = baseName
			org.TermsUpdatedAt = time.Now().UTC()
		}
	}

	if err := h.OrgStore.UpsertOrganization(r.Context(), *org); err != nil {
		slog.Error("Failed to save club settings", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/collector_admin?saved=1", http.StatusSeeOther)
}
