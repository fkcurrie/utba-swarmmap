// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type stubGetSigner struct {
	stubUploadSigner
	lastBucket string
	lastKey    string
	lastExpiry time.Time
}

func (s *stubGetSigner) SignGetURL(bucket, objectKey string, expiresAt time.Time) (string, error) {
	s.lastBucket = bucket
	s.lastKey = objectKey
	s.lastExpiry = expiresAt
	return "https://storage.googleapis.com/" + bucket + "/" + objectKey + "?X-Goog-Signature=test", nil
}

func TestSignMediaURLsHourAlignedAndBucketScoped(t *testing.T) {
	signer := &stubGetSigner{}
	h := &Handlers{BucketName: "swarmmap-core-media-za", UploadSigner: signer}
	now := time.Date(2026, 12, 28, 15, 27, 45, 0, time.UTC)

	in := []string{
		"https://storage.googleapis.com/swarmmap-core-media-za/sw-1/photo.jpg",
		"https://storage.googleapis.com/other-bucket/sw-1/photo.jpg",
		"https://evil.example/photo.jpg",
	}
	out := h.signMediaURLs(in, now)
	if !strings.Contains(out[0], "X-Goog-Signature=test") {
		t.Fatalf("expected own-bucket URL to be signed, got %q", out[0])
	}
	if out[1] != in[1] || out[2] != in[2] {
		t.Fatalf("expected foreign URLs untouched, got %v", out)
	}
	wantExpiry := time.Date(2026, 12, 28, 17, 0, 0, 0, time.UTC)
	if !signer.lastExpiry.Equal(wantExpiry) {
		t.Fatalf("expected hour-aligned expiry %v, got %v", wantExpiry, signer.lastExpiry)
	}
	if signer.lastBucket != "swarmmap-core-media-za" || signer.lastKey != "sw-1/photo.jpg" {
		t.Fatalf("unexpected signing args: bucket=%q key=%q", signer.lastBucket, signer.lastKey)
	}
}

func TestTrackVisitDedupeCookie(t *testing.T) {
	mem := newE2EMemoryStore()
	h := &Handlers{Store: mem}
	today := time.Now().UTC().Format("2006-01-02")

	// First visit records and sets visit_day cookie.
	req1 := httptest.NewRequest(http.MethodPost, "/api/track_visit", bytes.NewBufferString(`{"visitorId":"v-1"}`))
	rr1 := httptest.NewRecorder()
	h.TrackVisitHandler(rr1, req1)
	if rr1.Code != http.StatusOK || !strings.Contains(rr1.Body.String(), "success") {
		t.Fatalf("first visit failed: %d %s", rr1.Code, rr1.Body.String())
	}
	var gotCookie *http.Cookie
	for _, c := range rr1.Result().Cookies() {
		if c.Name == "visit_day" {
			gotCookie = c
		}
	}
	if gotCookie == nil || gotCookie.Value != today || !gotCookie.HttpOnly || !gotCookie.Secure {
		t.Fatalf("expected HttpOnly Secure visit_day=%s cookie, got %+v", today, gotCookie)
	}

	// Second visit on same UTC day returns already_counted without hitting store.
	errH := &Handlers{Store: &MockStore{ReturnError: true}}
	req2 := httptest.NewRequest(http.MethodPost, "/api/track_visit", bytes.NewBufferString(`{"visitorId":"v-1"}`))
	req2.AddCookie(gotCookie)
	rr2 := httptest.NewRecorder()
	errH.TrackVisitHandler(rr2, req2)
	if rr2.Code != http.StatusOK || !strings.Contains(rr2.Body.String(), "already_counted") {
		t.Fatalf("expected already_counted dedupe without store write, got %d %s", rr2.Code, rr2.Body.String())
	}
}
