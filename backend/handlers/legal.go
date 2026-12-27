// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"log/slog"
	"net/http"
)

// TermsHandler renders the Terms of Service and liability disclaimer page.
func (h *Handlers) TermsHandler(w http.ResponseWriter, r *http.Request) {
	data := h.baseTemplateData("Terms & Disclaimer", h.getSession(r))
	if err := h.Templates.ExecuteTemplate(w, "terms.html", data); err != nil {
		slog.Error("Error executing terms template", "error", err)
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
	}
}

// PrivacyHandler renders the Privacy Policy and GDPR/PIPEDA DSAR contact page.
func (h *Handlers) PrivacyHandler(w http.ResponseWriter, r *http.Request) {
	data := h.baseTemplateData("Privacy Policy", h.getSession(r))
	if err := h.Templates.ExecuteTemplate(w, "privacy.html", data); err != nil {
		slog.Error("Error executing privacy template", "error", err)
		http.Error(w, "Failed to render page", http.StatusInternalServerError)
	}
}
