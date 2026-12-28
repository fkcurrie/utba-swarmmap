// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

func (h *Handlers) VisitsAPIHandler(w http.ResponseWriter, r *http.Request) {
	rangeStr := r.URL.Query().Get("range")
	days := 7 // Default to 7 days
	switch rangeStr {
	case "24h":
		days = 1
	case "30d":
		days = 30
	case "60d":
		days = 60
	case "6m":
		days = 180
	case "12m":
		days = 365
	}

	visits, err := h.Store.GetVisitCounts(r.Context(), days)
	if err != nil {
		slog.Error("Error getting visit counts", "error", err) // #nosec G706
		h.jsonError(w, "Failed to retrieve visit data", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(visits); err != nil {
		slog.Error("Error encoding visits to JSON", "error", err) // #nosec G706
	}
}

func (h *Handlers) TrackVisitHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.jsonError(w, "Only POST method is allowed", http.StatusMethodNotAllowed)
		return
	}

	// Limit request body size to 1MB
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var reqBody struct {
		VisitorID string `json:"visitorId"`
	}

	if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
		h.jsonError(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if reqBody.VisitorID == "" {
		h.jsonError(w, "Visitor ID is required", http.StatusBadRequest)
		return
	}

	// Avoid counting repeated refreshes from the same browser on the same UTC day
	// without storing UUID arrays in Firestore.
	today := time.Now().UTC().Format("2006-01-02")
	if cookie, err := r.Cookie("visit_day"); err == nil && cookie.Value == today {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "already_counted"})
		return
	}

	if err := h.Store.TrackVisit(r.Context(), reqBody.VisitorID); err != nil {
		slog.Error("Failed to track visit", "error", err) // #nosec G706
		h.jsonError(w, "Failed to track visit", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "visit_day",
		Value:    today,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(map[string]string{"status": "success"}); err != nil {
		slog.Error("Failed to encode track visit response", "error", err) // #nosec G706
	}
}
