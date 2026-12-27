// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type stubUploadSigner struct {
	policy *SignedPostPolicy
	err    error
	last   struct {
		bucket, key, ct string
		maxBytes        int64
	}
}

func (s *stubUploadSigner) GeneratePostPolicy(_ context.Context, bucket, key, ct string, maxBytes int64, expiresAt time.Time) (*SignedPostPolicy, error) {
	s.last.bucket = bucket
	s.last.key = key
	s.last.ct = ct
	s.last.maxBytes = maxBytes
	if s.err != nil {
		return nil, s.err
	}
	if s.policy != nil {
		return s.policy, nil
	}
	return &SignedPostPolicy{
		URL:       "https://storage.googleapis.com/" + bucket,
		Fields:    map[string]string{"key": key},
		ObjectKey: key,
		MaxBytes:  maxBytes,
		ExpiresAt: expiresAt,
	}, nil
}

func TestSignUploadHandler(t *testing.T) {
	signer := &stubUploadSigner{}
	h := &Handlers{
		BucketName:   "swarmmap-test-media",
		UploadSigner: signer,
	}

	t.Run("valid photo returns staging V4 policy", func(t *testing.T) {
		body := `{"filename":"swarm.jpg","contentType":"image/jpeg","sizeBytes":2048}`
		rr := httptest.NewRecorder()
		h.SignUploadHandler(rr, httptest.NewRequest(http.MethodPost, "/api/uploads/sign", bytes.NewBufferString(body)))
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rr.Code, rr.Body.String())
		}
		var got SignedPostPolicy
		if err := json.NewDecoder(rr.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(got.ObjectKey, "staging/") || !strings.HasSuffix(got.ObjectKey, ".jpg") {
			t.Fatalf("unexpected objectKey: %s", got.ObjectKey)
		}
		if signer.last.maxBytes != MaxDirectUploadBytes || signer.last.ct != "image/jpeg" {
			t.Fatalf("unexpected signer args: %+v", signer.last)
		}
	})

	t.Run("rejects disallowed extension", func(t *testing.T) {
		body := `{"filename":"evil.svg","contentType":"image/svg+xml","sizeBytes":100}`
		rr := httptest.NewRecorder()
		h.SignUploadHandler(rr, httptest.NewRequest(http.MethodPost, "/api/uploads/sign", bytes.NewBufferString(body)))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
	})

	t.Run("rejects mismatched contentType", func(t *testing.T) {
		body := `{"filename":"photo.png","contentType":"text/html","sizeBytes":100}`
		rr := httptest.NewRecorder()
		h.SignUploadHandler(rr, httptest.NewRequest(http.MethodPost, "/api/uploads/sign", bytes.NewBufferString(body)))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
	})

	t.Run("rejects oversized upload", func(t *testing.T) {
		body := `{"filename":"huge.mp4","contentType":"video/mp4","sizeBytes":104857601}`
		rr := httptest.NewRecorder()
		h.SignUploadHandler(rr, httptest.NewRequest(http.MethodPost, "/api/uploads/sign", bytes.NewBufferString(body)))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rr.Code)
		}
	})

	t.Run("returns 502 on signer failure", func(t *testing.T) {
		hErr := &Handlers{BucketName: "b", UploadSigner: &stubUploadSigner{err: errors.New("boom")}}
		body := `{"filename":"swarm.jpg","contentType":"image/jpeg","sizeBytes":2048}`
		rr := httptest.NewRecorder()
		hErr.SignUploadHandler(rr, httptest.NewRequest(http.MethodPost, "/api/uploads/sign", bytes.NewBufferString(body)))
		if rr.Code != http.StatusBadGateway {
			t.Fatalf("expected 502, got %d", rr.Code)
		}
	})
}
