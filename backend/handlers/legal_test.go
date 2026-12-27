// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func TestLegalPagesAndSiteConfig(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("failed to parse templates: %v", err)
	}
	h := &Handlers{
		Templates: tmpl,
		SiteConfig: models.SiteConfig{
			AppName:      "GlobalBees",
			ContactEmail: "hello@globalbees.example",
			DSAREmail:    "dpo@globalbees.example",
		},
	}

	// /terms renders configured app name and liability disclaimer.
	termsRR := httptest.NewRecorder()
	h.TermsHandler(termsRR, httptest.NewRequest(http.MethodGet, "/terms", nil))
	if termsRR.Code != http.StatusOK {
		t.Fatalf("GET /terms: expected 200, got %d", termsRR.Code)
	}
	if !strings.Contains(termsRR.Body.String(), "GlobalBees") || !strings.Contains(termsRR.Body.String(), "hello@globalbees.example") {
		t.Errorf("GET /terms missing SiteConfig values")
	}

	// /privacy renders DSAR contact email.
	privRR := httptest.NewRecorder()
	h.PrivacyHandler(privRR, httptest.NewRequest(http.MethodGet, "/privacy", nil))
	if privRR.Code != http.StatusOK {
		t.Fatalf("GET /privacy: expected 200, got %d", privRR.Code)
	}
	if !strings.Contains(privRR.Body.String(), "dpo@globalbees.example") {
		t.Errorf("GET /privacy missing DSAR email")
	}
}
