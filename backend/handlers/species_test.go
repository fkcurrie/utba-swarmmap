// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/models"
)

type stubSpeciesClassifier struct {
	res    *SpeciesResult
	err    error
	called bool
}

func (s *stubSpeciesClassifier) ClassifyPhoto(_ context.Context, _ []byte, _ string) (*SpeciesResult, error) {
	s.called = true
	return s.res, s.err
}

func makeJPEGMultipart(t *testing.T, extra map[string]string) (*http.Request, error) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range extra {
		_ = mw.WriteField(k, v)
	}
	fw, err := mw.CreateFormFile("photo", "swarm.jpg")
	if err != nil {
		return nil, err
	}
	// Minimal JPEG magic header bytes
	_, _ = fw.Write([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01})
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/media/classify", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req, nil
}

func TestClassifyMediaFlagsWaspAndBumblebeeWithServerCopy(t *testing.T) {
	clf := &stubSpeciesClassifier{res: &SpeciesResult{Category: "wasp_or_hornet", Confidence: "high", ModelVersion: "gemini-4-neon-001"}}
	h := &Handlers{SpeciesClassifier: clf, SpeciesDailyCap: NewDailyAICounter(10)}
	req, _ := makeJPEGMultipart(t, nil)
	rr := httptest.NewRecorder()
	h.ClassifyMediaHandler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}
	var out struct {
		Warn     bool   `json:"warn"`
		Category string `json:"category"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Warn || out.Category != "wasp_or_hornet" || !strings.Contains(out.Message, "wasps or hornets") {
		t.Fatalf("unexpected wasp response: %+v", out)
	}
}

func TestClassifyMediaHonoursClubDisableGlobalAIAndDailyCap(t *testing.T) {
	clf := &stubSpeciesClassifier{res: &SpeciesResult{Category: "honeybee_swarm", Confidence: "high"}}
	orgStore := newMockOrgStore([]models.Organization{
		{
			ID: "org-strict", Slug: "strict-club", Status: "verified", DataRegion: "eur", DisableGlobalAI: true,
			ServiceArea: models.ServiceArea{Type: "radius", Center: models.GeoPoint{Lat: 50.85, Lng: 4.35}, RadiusKm: 20},
		},
	})
	h := &Handlers{SpeciesClassifier: clf, OrgStore: orgStore, SpeciesDailyCap: NewDailyAICounter(1)}

	// Club opted out -> classifier MUST NOT be called.
	reqOptOut, _ := makeJPEGMultipart(t, map[string]string{"lat": "50.85", "lng": "4.35"})
	rr1 := httptest.NewRecorder()
	h.ClassifyMediaHandler(rr1, reqOptOut)
	if clf.called || !strings.Contains(rr1.Body.String(), "club_opted_out") {
		t.Fatalf("expected club_opted_out without calling AI, called=%v body=%s", clf.called, rr1.Body.String())
	}

	// First allowed call succeeds; second hits daily cap.
	reqOK, _ := makeJPEGMultipart(t, nil)
	rr2 := httptest.NewRecorder()
	h.ClassifyMediaHandler(rr2, reqOK)
	if !clf.called || !strings.Contains(rr2.Body.String(), "honeybee_swarm") {
		t.Fatalf("expected first call to classify, got %s", rr2.Body.String())
	}
	clf.called = false
	reqCap, _ := makeJPEGMultipart(t, nil)
	rr3 := httptest.NewRecorder()
	h.ClassifyMediaHandler(rr3, reqCap)
	if clf.called || !strings.Contains(rr3.Body.String(), "daily_cap_reached") {
		t.Fatalf("expected daily_cap_reached without calling AI, got %s", rr3.Body.String())
	}
}
