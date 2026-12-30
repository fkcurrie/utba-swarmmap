// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/contactcheck"
	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/orgs"
	"github.com/fkcurrie/utba-swarmmap/store"
	"github.com/google/uuid"
)

const maxFileSize = int64(50 << 20) // 50MB

var (
	allowedImageTypes = map[string]bool{
		"image/jpeg": true,
		"image/png":  true,
		"image/gif":  true,
		"image/heic": true,
		"image/heif": true,
	}
	allowedVideoTypes = map[string]bool{
		"video/mp4":       true,
		"video/webm":      true,
		"video/quicktime": true,
		"video/x-msvideo": true,
		"video/avi":       true,
		"video/mov":       true,
		"video/3gpp":      true,
		"video/3gp":       true,
		"video/mpeg":      true,
		"video/ogg":       true,
		"video/mp2t":      true, // .ts files
		"video/hevc":      true,
	}
)

func (h *Handlers) PrepareSwarmHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxFileSize)
	if err := r.ParseMultipartForm(maxFileSize); err != nil && err != http.ErrNotMultipart { // #nosec G120
		slog.Error("Failed to parse multipart form", "error", err)
		h.jsonError(w, "Failed to parse form", http.StatusBadRequest)
		return
	}

	// Validate required fields
	description := r.FormValue("description")
	if description == "" {
		h.jsonError(w, "Description is required", http.StatusBadRequest)
		return
	}

	latitude := r.FormValue("latitude")
	longitude := r.FormValue("longitude")
	lat, lon, err := validateCoordinates(latitude, longitude)
	if err != nil {
		h.jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}

	nearestIntersection := r.FormValue("intersection")
	if nearestIntersection == "" {
		h.jsonError(w, "Nearest intersection is required", http.StatusBadRequest)
		return
	}

	// Validate files
	form := r.MultipartForm
	if form == nil || form.File == nil {
		h.jsonError(w, "No files uploaded", http.StatusBadRequest)
		return
	}

	mediaFilenames := []string{}
	for _, files := range form.File {
		for _, file := range files {
			if err := h.validateFile(file); err != nil {
				h.jsonError(w, err.Error(), http.StatusBadRequest)
				return
			}
			mediaFilenames = append(mediaFilenames, file.Filename)
		}
	}

	swarmID := uuid.New().String()

	mediaURLs := []string{}
	for _, files := range form.File {
		for _, fileHeader := range files {
			file, err := fileHeader.Open()
			if err != nil {
				slog.Error("Failed to open uploaded file", "error", err, "filename", h.sanitize(fileHeader.Filename)) // #nosec G706
				h.jsonError(w, fmt.Sprintf("Failed to open file: %v", err), http.StatusInternalServerError)
				return
			}
			url, err := h.Store.UploadToGCS(r.Context(), swarmID, file, fileHeader.Filename)
			if closeErr := file.Close(); closeErr != nil {
				slog.Warn("Failed to close file after upload", "error", closeErr)
			}
			if err != nil {
				slog.Error("Failed to upload file to GCS", "error", err, "filename", h.sanitize(fileHeader.Filename)) // #nosec G706
				h.jsonError(w, "Failed to upload file to storage", http.StatusInternalServerError)
				return
			}
			mediaURLs = append(mediaURLs, url)
		}
	}

	// Return the summary and UUID (no saving yet)
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]interface{}{
		"referenceID":         swarmID,
		"description":         description,
		"latitude":            lat,
		"longitude":           lon,
		"nearestIntersection": nearestIntersection,
		"mediaFilenames":      mediaFilenames,
		"mediaURLs":           mediaURLs,
	}); err != nil {
		slog.Error("Failed to encode swarm summary", "error", err)
	}
}

func (h *Handlers) ConfirmSwarmHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxFileSize)
	if err := r.ParseMultipartForm(maxFileSize); err != nil && err != http.ErrNotMultipart { // #nosec G120
		slog.Error("Failed to parse multipart form", "error", err)
		h.jsonError(w, "Failed to parse form", http.StatusBadRequest)
		return
	}

	// Validate reference ID
	rawSwarmID := r.FormValue("referenceID")
	if rawSwarmID == "" {
		h.jsonError(w, "Reference ID is required", http.StatusBadRequest)
		return
	}
	parsedID, err := uuid.Parse(rawSwarmID)
	if err != nil || rawSwarmID != parsedID.String() {
		h.jsonError(w, "Invalid reference ID", http.StatusBadRequest)
		return
	}
	swarmID := parsedID.String()

	turnstileToken := r.FormValue("turnstileToken")
	if turnstileToken == "" {
		turnstileToken = r.FormValue("cf-turnstile-response")
	}
	if code, msg := h.verifyTurnstileIfEnabled(r, turnstileToken); code != 0 {
		h.jsonError(w, msg, code)
		return
	}

	// Validate required fields
	description := r.FormValue("description")
	if description == "" {
		h.jsonError(w, "Description is required", http.StatusBadRequest)
		return
	}

	latitude := r.FormValue("latitude")
	longitude := r.FormValue("longitude")
	lat, lon, err := validateCoordinates(latitude, longitude)
	if err != nil {
		h.jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}

	nearestIntersection := r.FormValue("intersection")
	if nearestIntersection == "" {
		h.jsonError(w, "Nearest intersection is required", http.StatusBadRequest)
		return
	}

	// Get contact information (optional) with strict length bounds.
	reporterName := strings.TrimSpace(r.FormValue("reporterName"))
	reporterEmail := strings.TrimSpace(r.FormValue("reporterEmail"))
	reporterPhone := strings.TrimSpace(r.FormValue("reporterPhone"))
	if len(description) > 2000 || len(nearestIntersection) > 200 ||
		len(reporterName) > 120 || len(reporterEmail) > 254 || len(reporterPhone) > 40 {
		h.jsonError(w, "One or more fields exceed the maximum allowed length", http.StatusBadRequest)
		return
	}

	// Offline validation: libphonenumber numbering plan + junk/fictional filter + email syntax/disposable/MX.
	phoneE164 := ""
	if reporterPhone != "" {
		validatedPhone, pErr := contactcheck.ValidatePhone(reporterPhone, phoneRegionHint(r, ""))
		if pErr != nil {
			h.jsonError(w, pErr.Error(), http.StatusBadRequest)
			return
		}
		phoneE164 = validatedPhone
		reporterPhone = validatedPhone
	}
	if reporterEmail != "" {
		if eErr := contactcheck.ValidateEmail(r.Context(), reporterEmail, h.EmailMXResolver); eErr != nil {
			h.jsonError(w, eErr.Error(), http.StatusBadRequest)
			return
		}
	}
	// Derive reporterSessionID strictly from the HttpOnly cookie so callers cannot
	// inject fake reports into another visitor's session.
	reporterSessionID := ""
	if cookie, cookieErr := r.Cookie("reporter_session"); cookieErr == nil {
		v := strings.TrimSpace(cookie.Value)
		if v != "" && v != "null" && v != "undefined" && len(v) <= 64 {
			reporterSessionID = v
		}
	}
	mediaURLs := make([]string, 0, len(r.Form["mediaURLs"]))
	for _, rawURL := range r.Form["mediaURLs"] {
		if err := validateMediaURL(rawURL, h.BucketName, swarmID); err != nil {
			h.jsonError(w, err.Error(), http.StatusBadRequest)
			return
		}
		mediaURLs = append(mediaURLs, rawURL)
	}

	// Validate every direct file upload BEFORE reserving the Firestore document
	// or uploading any bytes to GCS.
	form := r.MultipartForm
	if form != nil && form.File != nil {
		for _, files := range form.File {
			for _, fileHeader := range files {
				if err := h.validateFile(fileHeader); err != nil {
					h.jsonError(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
		}
	}

	now := time.Now().UTC()
	possibleDuplicate := false
	if existing, listErr := h.Store.GetAllSwarms(r.Context()); listErr == nil {
		rateLimited, dup := evaluateSwarmSpam(existing, reporterPhone, lat, lon, now)
		if rateLimited {
			h.jsonError(w, "Too many reports from this phone number recently — please call your local club directly if urgent.", http.StatusTooManyRequests)
			return
		}
		possibleDuplicate = dup
	} else {
		slog.Warn("Unable to check recent swarms for spam/duplicate signals", "error", listErr)
	}
	geohash4 := orgs.EncodeGeohash(lat, lon, 4)
	matchedOrgID := ""
	retentionDays := 30
	shareStats := true
	if h.OrgStore != nil {
		if allOrgs, orgErr := h.OrgStore.ListOrganizations(r.Context()); orgErr == nil {
			verified := make([]models.Organization, 0, len(allOrgs))
			for _, o := range allOrgs {
				if o.Status == "verified" && !o.IsTest {
					verified = append(verified, o)
				}
			}
			match := orgs.MatchOrganizations(models.GeoPoint{Lat: lat, Lng: lon}, verified)
			if !match.Uncovered && len(match.MatchedOrgIDs) > 0 {
				matchedOrgID = match.MatchedOrgIDs[0]
				for _, o := range verified {
					if o.ID == matchedOrgID {
						if o.RetentionDays > 0 {
							retentionDays = o.RetentionDays
						}
						shareStats = o.SharesAnonymisedStats()
						break
					}
				}
			}
		}
	}

	// Optional carrier lookup (Twilio Lookup v2) to reject dead numbers & flag VoIP lines.
	phoneLineType := ""
	if h.PhoneLookup != nil && phoneE164 != "" {
		lookupRes, lErr := h.PhoneLookup.Lookup(r.Context(), phoneE164)
		if lErr != nil {
			slog.Warn("Phone lookup unavailable; proceeding without carrier check", "error", lErr)
		} else {
			if !lookupRes.Valid {
				h.jsonError(w, "That phone number does not appear to be active. Please double-check it.", http.StatusBadRequest)
				return
			}
			phoneLineType = lookupRes.LineType
		}
	}

	phoneVerified := phoneE164 != "" && h.isPhoneCookieVerified(r, phoneE164, now)
	hasMedia := len(mediaURLs) > 0 || (form != nil && len(form.File) > 0)
	if h.SMSVerifier != nil && phoneE164 != "" && shouldRequireSMS(hasMedia, phoneLineType, possibleDuplicate) && !phoneVerified {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPreconditionRequired)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error":                   "Quick SMS verification required for this report. We will text a one-time code to confirm your number.",
			"requiresSmsVerification": true,
			"phoneE164":               phoneE164,
		})
		return
	}

	emailVerifyToken := ""
	var emailVerifySentAt time.Time
	if reporterEmail != "" && h.EmailSender != nil {
		emailVerifyToken = uuid.NewString()
		emailVerifySentAt = now
	}

	report := models.SwarmReport{
		ID:                   swarmID,
		OrgID:                matchedOrgID,
		Geohash4:             geohash4,
		ExpireAt:             now.AddDate(0, 0, retentionDays),
		Description:          description,
		Status:               "Reported",
		DisplayStatus:        "Reported",
		PossibleDuplicate:    possibleDuplicate,
		Latitude:             lat,
		Longitude:            lon,
		NearestIntersection:  nearestIntersection,
		ReportedTimestamp:    now,
		LastUpdatedTimestamp: now,
		ReportedMediaURLs:    mediaURLs,
		ReporterName:         reporterName,
		ReporterEmail:        reporterEmail,
		EmailVerifyToken:     emailVerifyToken,
		EmailVerifySentAt:    emailVerifySentAt,
		ReporterPhone:        reporterPhone,
		PhoneLineType:        phoneLineType,
		PhoneVerified:        phoneVerified,
		ReporterSessionID:    reporterSessionID,
	}

	// Reserve the swarm document before uploading multipart blobs so duplicate
	// referenceID attempts return 409 without creating orphaned GCS objects.
	if err := h.Store.CreateSwarm(r.Context(), report); err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			h.jsonError(w, "Swarm report already exists", http.StatusConflict)
			return
		}
		slog.Error("Error creating swarm in store", "error", err)
		h.jsonError(w, "Failed to save report", http.StatusInternalServerError)
		return
	}
	if h.AggregateStore != nil && shareStats && geohash4 != "" {
		if aggErr := h.AggregateStore.IncrementSwarmAggregate(r.Context(), now.Format("2006-01-02"), geohash4, "reported"); aggErr != nil {
			slog.Warn("Failed to increment swarm aggregate", "error", aggErr)
		}
	}
	if h.EmailSender != nil && reporterEmail != "" && emailVerifyToken != "" {
		verifyURL := h.buildSwarmEmailVerifyURL(r, emailVerifyToken)
		if mailErr := h.EmailSender.SendVerificationEmail(r.Context(), reporterEmail, h.effectiveSiteConfig().AppName, verifyURL); mailErr != nil {
			slog.Warn("Failed to send reporter email verification link", "error", mailErr, "swarmID", h.sanitize(swarmID)) // #nosec G706
		}
	}

	// Handle direct file uploads after reserving the document
	uploadedAny := false
	if form != nil && form.File != nil {
		for _, files := range form.File {
			for _, fileHeader := range files {
				file, err := fileHeader.Open()
				if err != nil {
					slog.Error("Error opening uploaded file", "error", err, "filename", h.sanitize(fileHeader.Filename)) // #nosec G706
					h.jsonError(w, "Failed to open uploaded file", http.StatusInternalServerError)
					return
				}
				uploadedURL, err := h.Store.UploadToGCS(r.Context(), swarmID, file, fileHeader.Filename)
				if closeErr := file.Close(); closeErr != nil {
					slog.Warn("Failed to close file", "error", closeErr)
				}
				if err != nil {
					slog.Error("Error uploading file to GCS", "error", err, "filename", h.sanitize(fileHeader.Filename)) // #nosec G706
					h.jsonError(w, "Failed to upload file to storage", http.StatusInternalServerError)
					return
				}
				mediaURLs = append(mediaURLs, uploadedURL)
				uploadedAny = true
			}
		}
	}

	if uploadedAny {
		report.ReportedMediaURLs = mediaURLs
		if err := h.Store.UpdateSwarm(r.Context(), swarmID, []firestore.Update{
			{Path: "reportedMediaURLs", Value: mediaURLs},
		}); err != nil {
			slog.Error("Error updating swarm media URLs", "error", err, "id", h.sanitize(swarmID)) // #nosec G706
			h.jsonError(w, "Failed to save uploaded media", http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(report); err != nil {
		slog.Error("Failed to encode swarm report", "error", err)
	}
}

func validateCoordinates(lat, lon string) (float64, float64, error) {
	latitude, err := strconv.ParseFloat(lat, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid latitude: %v", err)
	}
	if latitude < -90 || latitude > 90 {
		return 0, 0, fmt.Errorf("latitude must be between -90 and 90")
	}

	longitude, err := strconv.ParseFloat(lon, 64)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid longitude: %v", err)
	}
	if longitude < -180 || longitude > 180 {
		return 0, 0, fmt.Errorf("longitude must be between -180 and 180")
	}

	return latitude, longitude, nil
}

var (
	errSwarmForbidden = errors.New("forbidden swarm mutation")
	errSwarmConflict  = errors.New("swarm state conflict")

	allowedSwarmStatuses = map[string]bool{
		"Reported": true,
		"Verified": true,
		"Claimed":  true,
		"Captured": true,
		"Spam":     true,
	}
)

func isSwarmAdmin(session *models.Session) bool {
	return session != nil && (session.Role == "collector_admin" || session.Role == "site_admin")
}

func (h *Handlers) UpdateSwarmStatusHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, "Only POST method is allowed", http.StatusMethodNotAllowed)
		return
	}

	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok || session == nil {
		h.jsonError(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Limit request body size to 1MB to prevent memory exhaustion (G120)
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var updateReq struct {
		ID             string `json:"id"`
		Status         string `json:"status"`
		BeekeeperNotes string `json:"beekeeperNotes"`
	}

	isJSON := strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json")
	if isJSON {
		if err := json.NewDecoder(r.Body).Decode(&updateReq); err != nil {
			h.jsonError(w, "Invalid JSON request body", http.StatusBadRequest)
			return
		}
	} else {
		// Fallback to form values
		updateReq.ID = r.FormValue("id")
		updateReq.Status = r.FormValue("status")
		updateReq.BeekeeperNotes = r.FormValue("beekeeperNotes")
	}

	if updateReq.ID == "" || updateReq.Status == "" {
		h.jsonError(w, "Missing id or status in request", http.StatusBadRequest)
		return
	}
	if !allowedSwarmStatuses[updateReq.Status] {
		h.jsonError(w, "Invalid swarm status", http.StatusBadRequest)
		return
	}

	currentTime := time.Now().UTC()
	trimmedNotes := strings.TrimSpace(updateReq.BeekeeperNotes)
	var capturedGeo4, capturedOrgID string
	newlyCaptured := false
	err := h.Store.MutateSwarm(r.Context(), updateReq.ID, func(current *models.SwarmReport) ([]firestore.Update, error) {
		if !sameOrgScope(session, current.OrgID) {
			return nil, errSwarmForbidden
		}
		if !isSwarmAdmin(session) && current.AssignedCollectorID != session.UserID {
			return nil, errSwarmForbidden
		}
		if updateReq.Status == "Captured" && current.Status != "Captured" {
			newlyCaptured = true
			capturedGeo4 = current.Geohash4
			capturedOrgID = current.OrgID
		}
		updates := []firestore.Update{
			{Path: "status", Value: updateReq.Status},
			{Path: "lastUpdatedTimestamp", Value: currentTime},
		}
		if trimmedNotes != "" {
			updates = append(updates, firestore.Update{Path: "beekeeperNotes", Value: trimmedNotes})
		}
		return updates, nil
	})
	if err == nil && newlyCaptured && h.AggregateStore != nil && capturedGeo4 != "" {
		shareStats := true
		if h.OrgStore != nil && capturedOrgID != "" {
			if allOrgs, orgErr := h.OrgStore.ListOrganizations(r.Context()); orgErr == nil {
				for _, o := range allOrgs {
					if o.ID == capturedOrgID {
						shareStats = o.SharesAnonymisedStats()
						break
					}
				}
			}
		}
		if shareStats {
			if aggErr := h.AggregateStore.IncrementSwarmAggregate(r.Context(), currentTime.Format("2006-01-02"), capturedGeo4, "captured"); aggErr != nil {
				slog.Warn("Failed to increment captured swarm aggregate", "error", aggErr)
			}
		}
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			h.jsonError(w, "Swarm not found", http.StatusNotFound)
		case errors.Is(err, errSwarmForbidden):
			h.jsonError(w, "Forbidden", http.StatusForbidden)
		default:
			slog.Error("Failed to update report in Firestore", "error", err, "id", h.sanitize(updateReq.ID)) // #nosec G706
			h.jsonError(w, "Error updating report", http.StatusInternalServerError)
		}
		return
	}

	// If it was a form submission, redirect back to dashboard
	if !isJSON {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (h *Handlers) AssignSwarmHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // Limit body to 1MB
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok || session == nil {
		slog.Error("Could not retrieve session from context")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	swarmID := r.FormValue("swarmID")
	action := r.FormValue("action")
	collectorID := strings.TrimSpace(r.FormValue("collectorID"))

	if swarmID == "" {
		http.Error(w, "Swarm ID required", http.StatusBadRequest)
		return
	}
	if action != "assign" && action != "unassign" {
		http.Error(w, "Invalid action", http.StatusBadRequest)
		return
	}

	targetID := session.UserID
	targetEmail := session.Username
	var targetOrgID string
	assigningOther := action == "assign" && collectorID != "" && collectorID != session.UserID
	if assigningOther {
		if !isSwarmAdmin(session) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		users, err := h.Store.GetAllUsers(r.Context())
		if err != nil {
			slog.Error("Failed to list users for dispatch", "error", err)
			http.Error(w, "Failed to assign catcher", http.StatusInternalServerError)
			return
		}
		var target *models.User
		for i := range users {
			if users[i].ID == collectorID {
				target = &users[i]
				break
			}
		}
		if target == nil || !sameOrgScope(session, target.OrgID) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if target.Status != "approved" || (target.Role != "collector" && target.Role != "collector_admin" && target.Role != "site_admin") {
			http.Error(w, "Target user is not an approved catcher", http.StatusBadRequest)
			return
		}
		targetID = target.ID
		targetEmail = target.Email
		targetOrgID = target.OrgID
	}

	err := h.Store.MutateSwarm(r.Context(), swarmID, func(current *models.SwarmReport) ([]firestore.Update, error) {
		if !sameOrgScope(session, current.OrgID) {
			return nil, errSwarmForbidden
		}
		switch action {
		case "assign":
			if assigningOther && current.OrgID != "" && targetOrgID != current.OrgID {
				return nil, errSwarmForbidden
			}
			if !isSwarmAdmin(session) && current.AssignedCollectorID != "" && current.AssignedCollectorID != session.UserID {
				return nil, errSwarmConflict
			}
			if !isSwarmAdmin(session) && current.Status != "Reported" && current.Status != "Verified" {
				return nil, errSwarmConflict
			}
			return []firestore.Update{
				{Path: "assignedCollectorID", Value: targetID},
				{Path: "assignedCollectorEmail", Value: targetEmail},
				{Path: "status", Value: "Claimed"},
				{Path: "lastUpdatedTimestamp", Value: time.Now()},
			}, nil
		case "unassign":
			if !isSwarmAdmin(session) && current.AssignedCollectorID != session.UserID {
				return nil, errSwarmForbidden
			}
			return []firestore.Update{
				{Path: "assignedCollectorID", Value: ""},
				{Path: "assignedCollectorEmail", Value: ""},
				{Path: "status", Value: "Reported"},
				{Path: "lastUpdatedTimestamp", Value: time.Now()},
			}, nil
		default:
			return nil, errSwarmConflict
		}
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, "Swarm not found", http.StatusNotFound)
		case errors.Is(err, errSwarmForbidden):
			http.Error(w, "Forbidden", http.StatusForbidden)
		case errors.Is(err, errSwarmConflict):
			if strings.Contains(r.Header.Get("Accept"), "text/html") {
				h.renderMessagePageWithStatus(w, http.StatusConflict, "Swarm Already Claimed", "Another collector has already claimed or updated this swarm. Return to your dashboard to see the latest list.", "/dashboard", "Return to Dashboard")
			} else {
				http.Error(w, "Swarm is already assigned or cannot be claimed", http.StatusConflict)
			}
		default:
			slog.Error("Failed to update swarm", "error", err, "id", h.sanitize(swarmID)) // #nosec G706
			http.Error(w, "Failed to update swarm", http.StatusInternalServerError)
		}
		return
	}

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (h *Handlers) ClaimSwarmHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // Limit body to 1MB
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok || session == nil {
		slog.Error("Could not retrieve session from context")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	swarmID := r.FormValue("swarmID")
	if swarmID == "" {
		http.Error(w, "Swarm ID required", http.StatusBadRequest)
		return
	}

	err := h.Store.MutateSwarm(r.Context(), swarmID, func(current *models.SwarmReport) ([]firestore.Update, error) {
		if !sameOrgScope(session, current.OrgID) {
			return nil, errSwarmForbidden
		}
		if current.AssignedCollectorID != "" && current.AssignedCollectorID != session.UserID {
			return nil, errSwarmConflict
		}
		if current.Status != "Reported" && current.Status != "Verified" && current.AssignedCollectorID != session.UserID {
			return nil, errSwarmConflict
		}
		return []firestore.Update{
			{Path: "assignedCollectorID", Value: session.UserID},
			{Path: "assignedCollectorEmail", Value: session.Username},
			{Path: "status", Value: "Claimed"},
			{Path: "lastUpdatedTimestamp", Value: time.Now()},
		}, nil
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, "Swarm not found", http.StatusNotFound)
		case errors.Is(err, errSwarmForbidden):
			http.Error(w, "Forbidden", http.StatusForbidden)
		case errors.Is(err, errSwarmConflict):
			http.Error(w, "Swarm is already claimed or unavailable", http.StatusConflict)
		default:
			slog.Error("Failed to update swarm", "error", err, "id", h.sanitize(swarmID)) // #nosec G706
			http.Error(w, "Failed to update swarm", http.StatusInternalServerError)
		}
		return
	}

	http.Redirect(w, r, "/swarmlist", http.StatusSeeOther)
}

func (h *Handlers) UnclaimSwarmHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // Limit body to 1MB
	session, ok := r.Context().Value(SessionContextKey).(*models.Session)
	if !ok || session == nil {
		slog.Error("Could not retrieve session from context")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	swarmID := r.FormValue("swarmID")
	if swarmID == "" {
		http.Error(w, "Swarm ID required", http.StatusBadRequest)
		return
	}

	err := h.Store.MutateSwarm(r.Context(), swarmID, func(current *models.SwarmReport) ([]firestore.Update, error) {
		if !sameOrgScope(session, current.OrgID) {
			return nil, errSwarmForbidden
		}
		if !isSwarmAdmin(session) && current.AssignedCollectorID != session.UserID {
			return nil, errSwarmForbidden
		}
		return []firestore.Update{
			{Path: "assignedCollectorID", Value: ""},
			{Path: "assignedCollectorEmail", Value: ""},
			{Path: "status", Value: "Reported"},
			{Path: "lastUpdatedTimestamp", Value: time.Now()},
		}, nil
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, "Swarm not found", http.StatusNotFound)
		case errors.Is(err, errSwarmForbidden):
			http.Error(w, "Forbidden", http.StatusForbidden)
		default:
			slog.Error("Failed to update swarm", "error", err, "id", h.sanitize(swarmID)) // #nosec G706
			http.Error(w, "Failed to update swarm", http.StatusInternalServerError)
		}
		return
	}

	slog.Info("Swarm unclaimed", "swarmID", h.sanitize(swarmID), "userID", h.sanitize(session.UserID)) // #nosec G706

	http.Redirect(w, r, "/swarmlist", http.StatusSeeOther)
}

func validateMediaURL(rawURL, bucketName, swarmID string) error {
	if bucketName == "" {
		return fmt.Errorf("media uploads are not configured")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid media URL")
	}
	if parsed.Scheme != "https" || parsed.Host != "storage.googleapis.com" {
		return fmt.Errorf("media URL must reference the application storage bucket")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("invalid media URL components")
	}
	if parsed.RawPath != "" || path.Clean(parsed.Path) != parsed.Path || rawURL != parsed.String() {
		return fmt.Errorf("invalid media URL path")
	}
	expectedPrefix := fmt.Sprintf("/%s/%s/", bucketName, swarmID)
	if !strings.HasPrefix(parsed.Path, expectedPrefix) {
		return fmt.Errorf("media URL does not match swarm reference ID")
	}
	filename := strings.TrimPrefix(parsed.Path, expectedPrefix)
	if filename == "" || strings.ContainsAny(filename, "/\\") || filename == "." || filename == ".." {
		return fmt.Errorf("invalid media filename in URL")
	}
	return nil
}

func (h *Handlers) validateFile(fileHeader *multipart.FileHeader) error {
	if fileHeader.Size > maxFileSize {
		return fmt.Errorf("file %s is too large (max size is 50MB)", fileHeader.Filename)
	}

	file, err := fileHeader.Open()
	if err != nil {
		return fmt.Errorf("failed to open file %s: %v", fileHeader.Filename, err)
	}
	defer file.Close()

	// Read the first 512 bytes completely to detect content type and container magic bytes.
	buffer := make([]byte, 512)
	n, err := io.ReadFull(file, buffer)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return fmt.Errorf("failed to read file %s: %v", fileHeader.Filename, err)
	}

	_, _, err = store.ValidateMediaHeader(fileHeader.Filename, buffer[:n])
	return err
}
