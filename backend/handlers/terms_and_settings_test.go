// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

type mediaMockStore struct {
	MockStore
	deletedURLs   []string
	deleteErr     error
	uploadedPDFs  []string
	uploadPDFURL  string
	uploadPDFErr  error
	deletedSwarms []string
}

func (m *mediaMockStore) DeleteMedia(_ context.Context, rawURL string) error {
	m.deletedURLs = append(m.deletedURLs, rawURL)
	return m.deleteErr
}

func (m *mediaMockStore) UploadClubTermsPDF(_ context.Context, slug string, _ io.Reader) (string, error) {
	m.uploadedPDFs = append(m.uploadedPDFs, slug)
	if m.uploadPDFErr != nil {
		return "", m.uploadPDFErr
	}
	if m.uploadPDFURL != "" {
		return m.uploadPDFURL, nil
	}
	return "https://storage.googleapis.com/test-bucket/club-terms/" + slug + "/waiver.pdf", nil
}

func (m *mediaMockStore) DeleteSwarm(_ context.Context, swarmID string) error {
	m.deletedSwarms = append(m.deletedSwarms, swarmID)
	return nil
}

func TestTermsPageGlobalSections(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	h := &Handlers{
		Templates: tmpl,
		SiteConfig: models.SiteConfig{
			AppName:      "Custom Bee Map",
			ContactEmail: "help@custom.example",
		},
	}
	req := httptest.NewRequest(http.MethodGet, "/terms", nil)
	rr := httptest.NewRecorder()
	h.TermsHandler(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for /terms, got %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"Custom Bee Map",
		"help@custom.example",
		"1. Who runs this site",
		"2. A directory, not a removal service",
		"3. Emergencies and lookalike insects",
		"4. If you report a swarm",
		"5. If you volunteer as a collector",
		"6. If you run a beekeeping club",
		"7. Photos, automatic checks, and acceptable use",
		"8. Risk, availability, and local sponsor listings",
		"9. Governing law, updates, and contact",
		"Ontario, Canada",
		"mandatory legal protections",
		"under 16",
		"fuel costs or a private fee",
		"911",
		"999",
		"112",
		"000",
		"beekeeping shops or bee services",
		"self-hosted copy",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected /terms to contain %q", want)
		}
	}
	if strings.Contains(body, "SwarmMap<") || strings.Contains(body, "SwarmMap ") {
		t.Errorf("found stale literal SwarmMap in /terms output")
	}
}

func TestApplyOrganizationWithTermsURLAndTextUpload(t *testing.T) {
	t.Run("blank terms allowed (add later)", func(t *testing.T) {
		orgStore := newMockOrgStore(nil)
		h := &Handlers{OrgStore: orgStore}
		payload := `{"slug":"blank-terms-club","name":"Blank Club","dataRegion":"nam","contactEmail":"a@example.org","lat":43.65,"lng":-79.38,"radiusKm":30}`
		req := httptest.NewRequest(http.MethodPost, "/api/organizations/apply", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.ApplyOrganizationHandler(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
		}
		got, _ := orgStore.GetOrganizationBySlug(context.Background(), "blank-terms-club")
		if got == nil || orgHasLocalTerms(got) {
			t.Fatalf("expected club without local terms, got %+v", got)
		}
	})

	t.Run("valid https termsURL stored", func(t *testing.T) {
		orgStore := newMockOrgStore(nil)
		h := &Handlers{OrgStore: orgStore}
		payload := `{"slug":"url-terms-club","name":"URL Club","dataRegion":"nam","contactEmail":"a@example.org","termsURL":"https://club.example.org/waiver","lat":43.65,"lng":-79.38,"radiusKm":30}`
		req := httptest.NewRequest(http.MethodPost, "/api/organizations/apply", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.ApplyOrganizationHandler(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
		}
		got, _ := orgStore.GetOrganizationBySlug(context.Background(), "url-terms-club")
		if got == nil || got.TermsURL != "https://club.example.org/waiver" {
			t.Fatalf("expected termsURL saved, got %+v", got)
		}
	})

	t.Run("rejects http and javascript termsURL", func(t *testing.T) {
		for _, bad := range []string{"http://club.example.org/waiver", "javascript:alert(1)"} {
			orgStore := newMockOrgStore(nil)
			h := &Handlers{OrgStore: orgStore}
			b, _ := json.Marshal(map[string]any{
				"slug":         "bad-url-club",
				"name":         "Bad URL Club",
				"dataRegion":   "nam",
				"contactEmail": "a@example.org",
				"termsURL":     bad,
				"lat":          43.65,
				"lng":          -79.38,
				"radiusKm":     30,
			})
			req := httptest.NewRequest(http.MethodPost, "/api/organizations/apply", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			h.ApplyOrganizationHandler(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Errorf("bad URL %q: expected 400, got %d", bad, rr.Code)
			}
		}
	})

	t.Run("multipart txt upload stores plain text safely", func(t *testing.T) {
		orgStore := newMockOrgStore(nil)
		h := &Handlers{OrgStore: orgStore}
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("slug", "txt-terms-club")
		_ = mw.WriteField("name", "Text Terms Club")
		_ = mw.WriteField("dataRegion", "nam")
		_ = mw.WriteField("contactEmail", "a@example.org")
		_ = mw.WriteField("lat", "43.65")
		_ = mw.WriteField("lng", "-79.38")
		_ = mw.WriteField("radiusKm", "25")
		fw, _ := mw.CreateFormFile("termsFile", "waiver.txt")
		_, _ = fw.Write([]byte("Club rules\n<script>alert(1)</script>"))
		_ = mw.Close()

		req := httptest.NewRequest(http.MethodPost, "/api/organizations/apply", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rr := httptest.NewRecorder()
		h.ApplyOrganizationHandler(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
		}
		got, _ := orgStore.GetOrganizationBySlug(context.Background(), "txt-terms-club")
		if got == nil || !strings.Contains(got.TermsText, "Club rules") || got.TermsFileName != "waiver.txt" {
			t.Fatalf("expected TermsText and filename stored, got %+v", got)
		}
	})

	t.Run("multipart rejects bad extension and fake PDF", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			file    string
			content string
		}{
			{"executable", "rules.exe", "MZfake"},
			{"fake pdf", "rules.pdf", "not actually a pdf"},
		} {
			orgStore := newMockOrgStore(nil)
			h := &Handlers{OrgStore: orgStore}
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			_ = mw.WriteField("slug", "rej-file-club")
			_ = mw.WriteField("name", "Reject File Club")
			_ = mw.WriteField("dataRegion", "nam")
			_ = mw.WriteField("contactEmail", "a@example.org")
			_ = mw.WriteField("lat", "43.65")
			_ = mw.WriteField("lng", "-79.38")
			_ = mw.WriteField("radiusKm", "25")
			fw, _ := mw.CreateFormFile("termsFile", tc.file)
			_, _ = fw.Write([]byte(tc.content))
			_ = mw.Close()

			req := httptest.NewRequest(http.MethodPost, "/api/organizations/apply", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			rr := httptest.NewRecorder()
			h.ApplyOrganizationHandler(rr, req)
			if rr.Code != http.StatusBadRequest {
				t.Errorf("%s: expected 400, got %d: %s", tc.name, rr.Code, rr.Body.String())
			}
		}
	})

	t.Run("multipart valid PDF uploads via store", func(t *testing.T) {
		orgStore := newMockOrgStore(nil)
		ms := &mediaMockStore{}
		h := &Handlers{OrgStore: orgStore, Store: ms}
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("slug", "pdf-terms-club")
		_ = mw.WriteField("name", "PDF Terms Club")
		_ = mw.WriteField("dataRegion", "nam")
		_ = mw.WriteField("contactEmail", "a@example.org")
		_ = mw.WriteField("lat", "43.65")
		_ = mw.WriteField("lng", "-79.38")
		_ = mw.WriteField("radiusKm", "25")
		fw, _ := mw.CreateFormFile("termsFile", "waiver.pdf")
		_, _ = fw.Write([]byte("%PDF-1.7\nminimal"))
		_ = mw.Close()

		req := httptest.NewRequest(http.MethodPost, "/api/organizations/apply", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		rr := httptest.NewRecorder()
		h.ApplyOrganizationHandler(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body.String())
		}
		got, _ := orgStore.GetOrganizationBySlug(context.Background(), "pdf-terms-club")
		if got == nil || got.TermsDocURL == "" || len(ms.uploadedPDFs) != 1 {
			t.Fatalf("expected PDF uploaded and TermsDocURL saved, got %+v", got)
		}
	})
}

func TestOrgTermsHandlerRedirectTextAnd404(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	orgStore := newMockOrgStore([]models.Organization{
		{
			ID:       "o-url",
			Slug:     "club-url",
			Name:     "URL Club",
			Status:   "verified",
			TermsURL: "https://example.org/club-rules",
		},
		{
			ID:             "o-txt",
			Slug:           "club-txt",
			Name:           "Text Club",
			Status:         "verified",
			TermsText:      "Line one\n<script>alert('xss')</script>",
			TermsFileName:  "waiver.txt",
			TermsUpdatedAt: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC),
		},
		{
			ID:     "o-none",
			Slug:   "club-none",
			Name:   "No Terms Club",
			Status: "verified",
		},
	})
	h := &Handlers{OrgStore: orgStore, Templates: tmpl}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /c/{slug}/terms", h.OrgTermsHandler)

	// 303 redirect for https:// URL
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/c/club-url/terms", nil))
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "https://example.org/club-rules" {
		t.Errorf("expected 303 to https://example.org/club-rules, got %d -> %q", rr.Code, rr.Header().Get("Location"))
	}

	// Escaped plain text rendering
	rrTxt := httptest.NewRecorder()
	mux.ServeHTTP(rrTxt, httptest.NewRequest(http.MethodGet, "/c/club-txt/terms", nil))
	if rrTxt.Code != http.StatusOK {
		t.Fatalf("expected 200 for text club terms, got %d", rrTxt.Code)
	}
	body := rrTxt.Body.String()
	if strings.Contains(body, "<script>alert('xss')</script>") {
		t.Fatalf("raw script tag must be escaped in club_terms.html")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;") {
		t.Fatalf("expected escaped script text inside club_terms.html")
	}

	// 404 branded page linking to /terms when missing
	rr404 := httptest.NewRecorder()
	mux.ServeHTTP(rr404, httptest.NewRequest(http.MethodGet, "/c/club-none/terms", nil))
	if rr404.Code != http.StatusNotFound || !strings.Contains(rr404.Body.String(), `href="/terms"`) {
		t.Errorf("expected 404 linking to /terms, got %d", rr404.Code)
	}
}

func TestUpdateClubSettingsAndIsolation(t *testing.T) {
	tmpl, err := template.ParseGlob("../templates/*.html")
	if err != nil {
		t.Fatalf("parse templates: %v", err)
	}
	orgStore := newMockOrgStore([]models.Organization{
		{
			ID:            "org-a",
			Slug:          "club-a",
			Name:          "Club A",
			Status:        "verified",
			ContactEmail:  "admin-a@example.org",
			ServiceArea:   models.ServiceArea{RadiusKm: 30},
			RetentionDays: 30,
		},
		{
			ID:            "org-b",
			Slug:          "club-b",
			Name:          "Club B",
			Status:        "verified",
			ContactEmail:  "admin-b@example.org",
			ServiceArea:   models.ServiceArea{RadiusKm: 40},
			RetentionDays: 45,
		},
	})
	h := &Handlers{OrgStore: orgStore, Templates: tmpl}
	sessA := &models.Session{UserID: "u-a", OrgID: "org-a", Role: "collector_admin"}

	// Attempting to target org-b as Club A's collector_admin still only modifies org-a.
	form := url.Values{
		"orgID":                   {"org-b"},
		"contactEmail":            {"updated-a@example.org"},
		"website":                 {"https://club-a.example.org"},
		"radiusKm":                {"75"},
		"retentionDays":           {"60"},
		"disableGlobalAI_present": {"1"},
		"disableGlobalAI":         {"on"},
		"termsURL":                {"https://club-a.example.org/terms"},
	}
	req := httptest.NewRequest(http.MethodPost, "/collector_admin/settings", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(context.WithValue(req.Context(), SessionContextKey, sessA))
	rr := httptest.NewRecorder()
	h.UpdateClubSettingsHandler(rr, req)

	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/collector_admin?saved=1" {
		t.Fatalf("expected 303 to /collector_admin?saved=1, got %d -> %q", rr.Code, rr.Header().Get("Location"))
	}
	orgA, _ := orgStore.GetOrganizationBySlug(context.Background(), "club-a")
	orgB, _ := orgStore.GetOrganizationBySlug(context.Background(), "club-b")
	if orgA.ContactEmail != "updated-a@example.org" || !orgA.DisableGlobalAI || orgA.TermsURL != "https://club-a.example.org/terms" || orgA.ServiceArea.RadiusKm != 75 || orgA.RetentionDays != 60 {
		t.Fatalf("expected org-a updated, got %+v", orgA)
	}
	if orgB.ContactEmail != "admin-b@example.org" || orgB.TermsURL != "" || orgB.DisableGlobalAI {
		t.Fatalf("expected org-b untouched (cross-club isolation), got %+v", orgB)
	}

	// Clearing terms reverts to standard Terms of Use.
	clearForm := url.Values{"clearTerms": {"on"}}
	reqClear := httptest.NewRequest(http.MethodPost, "/collector_admin/settings", strings.NewReader(clearForm.Encode()))
	reqClear.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqClear = reqClear.WithContext(context.WithValue(reqClear.Context(), SessionContextKey, sessA))
	rrClear := httptest.NewRecorder()
	h.UpdateClubSettingsHandler(rrClear, reqClear)
	if rrClear.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on clearTerms, got %d", rrClear.Code)
	}
	orgA, _ = orgStore.GetOrganizationBySlug(context.Background(), "club-a")
	if orgHasLocalTerms(orgA) {
		t.Fatalf("expected local terms cleared, got %+v", orgA)
	}
}

func TestDeleteSwarmCleansUpMedia(t *testing.T) {
	ms := &mediaMockStore{
		MockStore: MockStore{
			Swarms: []models.SwarmReport{
				{
					ID:                "sw-media-1",
					ReportedMediaURLs: []string{"https://storage.googleapis.com/b/sw-media-1/a.jpg"},
					CapturedMediaURLs: []string{"https://storage.googleapis.com/b/sw-media-1/b.jpg"},
				},
			},
		},
		deleteErr: errors.New("simulated GCS blip"),
	}
	h := &Handlers{Store: ms}
	form := url.Values{"swarmID": {"sw-media-1"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/delete_swarm", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.DeleteSwarmHandler(rr, req)

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 even when GCS delete returns error, got %d", rr.Code)
	}
	if len(ms.deletedURLs) != 2 {
		t.Fatalf("expected both reported and captured media URLs deleted, got %v", ms.deletedURLs)
	}
	if len(ms.deletedSwarms) != 1 || ms.deletedSwarms[0] != "sw-media-1" {
		t.Fatalf("expected swarm document deleted, got %v", ms.deletedSwarms)
	}
}

func TestVerifyCSRFAcceptsMultipartOnClubSettings(t *testing.T) {
	h := &Handlers{}
	called := false
	mw := h.VerifyCSRF(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	sess := &models.Session{UserID: "u-1", CSRFToken: "tok-secret-123"}

	buildReq := func(csrf string) *http.Request {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		if csrf != "" {
			_ = w.WriteField("csrf_token", csrf)
		}
		_ = w.Close()
		req := httptest.NewRequest(http.MethodPost, "/collector_admin/settings", &buf)
		req.Header.Set("Content-Type", w.FormDataContentType())
		return req.WithContext(context.WithValue(req.Context(), SessionContextKey, sess))
	}

	rrBad := httptest.NewRecorder()
	mw.ServeHTTP(rrBad, buildReq("wrong-token"))
	if rrBad.Code != http.StatusForbidden || called {
		t.Fatalf("expected 403 for invalid multipart CSRF token, got %d (called=%v)", rrBad.Code, called)
	}

	rrOK := httptest.NewRecorder()
	mw.ServeHTTP(rrOK, buildReq("tok-secret-123"))
	if rrOK.Code != http.StatusOK || !called {
		t.Fatalf("expected 200 for valid multipart CSRF token, got %d (called=%v)", rrOK.Code, called)
	}
}
