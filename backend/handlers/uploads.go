// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"cloud.google.com/go/storage"
	"github.com/fkcurrie/utba-swarmmap/store"
	"github.com/google/uuid"
)

const (
	// MaxDirectUploadBytes caps direct-to-GCS uploads at 100 MB.
	MaxDirectUploadBytes int64 = 100 << 20
	signedPostTTL              = 15 * time.Minute
)

// SignedPostPolicy represents a direct-to-GCS V4 Signed POST upload policy.
type SignedPostPolicy struct {
	URL       string            `json:"url"`
	Fields    map[string]string `json:"fields"`
	ObjectKey string            `json:"objectKey"`
	MaxBytes  int64             `json:"maxBytes"`
	ExpiresAt time.Time         `json:"expiresAt"`
}

// SignedPostPolicyGenerator abstracts GCS V4 Signed POST policy generation.
type SignedPostPolicyGenerator interface {
	GeneratePostPolicy(ctx context.Context, bucket, objectKey, contentType string, maxBytes int64, expiresAt time.Time) (*SignedPostPolicy, error)
}

// MediaGetSigner issues short-lived V4 Signed GET URLs for private UBLA buckets.
type MediaGetSigner interface {
	SignGetURL(bucket, objectKey string, expiresAt time.Time) (string, error)
}

// SignGetURL creates a V4 Signed GET URL for reading a private GCS object.
func (g *GCSSignedPostGenerator) SignGetURL(bucket, objectKey string, expiresAt time.Time) (string, error) {
	if g.Client == nil {
		return "", http.ErrServerClosed
	}
	opts := &storage.SignedURLOptions{
		Scheme:  storage.SigningSchemeV4,
		Method:  http.MethodGet,
		Expires: expiresAt,
	}
	return g.Client.Bucket(bucket).SignedURL(objectKey, opts)
}

// signMediaURLs rewrites canonical GCS URLs belonging to h.BucketName into
// hour-aligned V4 Signed GET URLs (valid 1-2 h) so browser caches hit cleanly.
func (h *Handlers) signMediaURLs(urls []string, now time.Time) []string {
	if len(urls) == 0 || h.BucketName == "" {
		return urls
	}
	signer, ok := h.UploadSigner.(MediaGetSigner)
	if !ok || signer == nil {
		return urls
	}
	expiresAt := now.UTC().Truncate(time.Hour).Add(2 * time.Hour)
	prefix := "/" + h.BucketName + "/"
	out := make([]string, len(urls))
	for i, raw := range urls {
		out[i] = raw
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme != "https" || parsed.Host != "storage.googleapis.com" || parsed.RawQuery != "" {
			continue
		}
		if !strings.HasPrefix(parsed.Path, prefix) {
			continue
		}
		objectKey := strings.TrimPrefix(parsed.Path, prefix)
		if objectKey == "" {
			continue
		}
		if signed, signErr := signer.SignGetURL(h.BucketName, objectKey, expiresAt); signErr == nil && signed != "" {
			out[i] = signed
		}
	}
	return out
}

// GCSSignedPostGenerator generates V4 Signed POST policies via ADC / IAM signBlob.
type GCSSignedPostGenerator struct {
	Client *storage.Client
}

// GeneratePostPolicy creates a V4 Signed POST policy restricted to [1, maxBytes] and contentType.
func (g *GCSSignedPostGenerator) GeneratePostPolicy(_ context.Context, bucket, objectKey, contentType string, maxBytes int64, expiresAt time.Time) (*SignedPostPolicy, error) {
	if g.Client == nil {
		return nil, http.ErrServerClosed
	}
	opts := &storage.PostPolicyV4Options{
		Expires: expiresAt,
		Conditions: []storage.PostPolicyV4Condition{
			storage.ConditionContentLengthRange(1, uint64(maxBytes)), // #nosec G115 -- maxBytes is validated > 0 and <= 100 MiB
			storage.ConditionStartsWith("$Content-Type", contentType),
		},
		Fields: &storage.PolicyV4Fields{
			ContentType: contentType,
		},
	}
	policy, err := g.Client.Bucket(bucket).GenerateSignedPostPolicyV4(objectKey, opts)
	if err != nil {
		return nil, err
	}
	return &SignedPostPolicy{
		URL:       policy.URL,
		Fields:    policy.Fields,
		ObjectKey: objectKey,
		MaxBytes:  maxBytes,
		ExpiresAt: expiresAt,
	}, nil
}

type signUploadRequest struct {
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	SizeBytes   int64  `json:"sizeBytes"`
}

// SignUploadHandler issues a V4 Signed POST policy targeting a 1-day-TTL staging/ prefix.
func (h *Handlers) SignUploadHandler(w http.ResponseWriter, r *http.Request) {
	if h.UploadSigner == nil || strings.TrimSpace(h.BucketName) == "" {
		h.jsonError(w, "Direct uploads are not configured", http.StatusServiceUnavailable)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req signUploadRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.jsonError(w, "Invalid JSON payload", http.StatusBadRequest)
		return
	}

	if req.SizeBytes <= 0 || req.SizeBytes > MaxDirectUploadBytes {
		h.jsonError(w, "File size must be between 1 byte and 100 MB", http.StatusBadRequest)
		return
	}
	allowedCT, ext, err := store.AllowedUploadContentType(req.Filename)
	if err != nil {
		h.jsonError(w, "Unsupported file extension", http.StatusBadRequest)
		return
	}
	reqCT := strings.ToLower(strings.TrimSpace(req.ContentType))
	if reqCT != "" && reqCT != allowedCT {
		h.jsonError(w, "contentType does not match file extension", http.StatusBadRequest)
		return
	}

	objectKey := "staging/" + uuid.NewString() + ext
	expiresAt := time.Now().UTC().Add(signedPostTTL)
	policy, err := h.UploadSigner.GeneratePostPolicy(r.Context(), h.BucketName, objectKey, allowedCT, MaxDirectUploadBytes, expiresAt)
	if err != nil {
		slog.Error("Failed to generate V4 signed upload policy", "error", err)
		h.jsonError(w, "Failed to sign upload URL", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(policy)
}
