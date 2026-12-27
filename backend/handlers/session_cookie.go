// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

const (
	sessionTokenPrefix = "v1."
	minSessionKeyBytes = 32
	defaultSessionTTL  = 24 * time.Hour
)

var (
	ErrSessionKeyTooShort = errors.New("session signing key must be at least 32 bytes")
	ErrInvalidToken       = errors.New("invalid session token")
	ErrExpiredToken       = errors.New("session token expired")
)

// SessionSigner signs and verifies stateless HMAC-SHA256 session cookies
// supporting dual keys (CurrentKey + optional PreviousKey) for zero-downtime rotation.
type SessionSigner struct {
	CurrentKey  []byte
	PreviousKey []byte
	TTL         time.Duration
	Now         func() time.Time
}

// NewSessionSigner builds a SessionSigner validating key length requirements.
func NewSessionSigner(currentKey, previousKey []byte, ttl time.Duration) (*SessionSigner, error) {
	if len(currentKey) < minSessionKeyBytes {
		return nil, ErrSessionKeyTooShort
	}
	if len(previousKey) > 0 && len(previousKey) < minSessionKeyBytes {
		return nil, ErrSessionKeyTooShort
	}
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	return &SessionSigner{
		CurrentKey:  append([]byte(nil), currentKey...),
		PreviousKey: append([]byte(nil), previousKey...),
		TTL:         ttl,
		Now:         time.Now,
	}, nil
}

func (s *SessionSigner) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// GenerateCSRFToken produces a cryptographically random URL-safe CSRF token.
func GenerateCSRFToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func computeMAC(key []byte, message string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(message))
	return mac.Sum(nil)
}

// Sign encodes and HMAC-signs a Session payload using CurrentKey.
func (s *SessionSigner) Sign(sess *models.Session) (string, error) {
	if len(s.CurrentKey) < minSessionKeyBytes {
		return "", ErrSessionKeyTooShort
	}
	if sess == nil {
		return "", ErrInvalidToken
	}
	copied := *sess
	if copied.ExpiresAt.IsZero() {
		ttl := s.TTL
		if ttl <= 0 {
			ttl = defaultSessionTTL
		}
		copied.ExpiresAt = s.now().Add(ttl)
	}
	if copied.CSRFToken == "" {
		tok, err := GenerateCSRFToken()
		if err != nil {
			return "", err
		}
		copied.CSRFToken = tok
	}

	payloadBytes, err := json.Marshal(&copied)
	if err != nil {
		return "", err
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := sessionTokenPrefix + encodedPayload
	sig := base64.RawURLEncoding.EncodeToString(computeMAC(s.CurrentKey, signingInput))
	return signingInput + "." + sig, nil
}

// Verify checks the HMAC signature against CurrentKey (then PreviousKey) and enforces expiry.
func (s *SessionSigner) Verify(token string) (*models.Session, error) {
	if !strings.HasPrefix(token, sessionTokenPrefix) {
		return nil, ErrInvalidToken
	}
	rest := strings.TrimPrefix(token, sessionTokenPrefix)
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 || dot == len(rest)-1 {
		return nil, ErrInvalidToken
	}
	encodedPayload := rest[:dot]
	encodedSig := rest[dot+1:]
	if strings.ContainsRune(encodedSig, '.') {
		return nil, ErrInvalidToken
	}

	sig, err := base64.RawURLEncoding.DecodeString(encodedSig)
	if err != nil {
		return nil, ErrInvalidToken
	}

	signingInput := sessionTokenPrefix + encodedPayload
	valid := len(s.CurrentKey) >= minSessionKeyBytes && hmac.Equal(sig, computeMAC(s.CurrentKey, signingInput))
	if !valid && len(s.PreviousKey) >= minSessionKeyBytes {
		valid = hmac.Equal(sig, computeMAC(s.PreviousKey, signingInput))
	}
	if !valid {
		return nil, ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return nil, ErrInvalidToken
	}

	var sess models.Session
	if err := json.Unmarshal(payloadBytes, &sess); err != nil {
		return nil, ErrInvalidToken
	}
	if sess.UserID == "" || sess.ExpiresAt.IsZero() {
		return nil, ErrInvalidToken
	}
	if !sess.ExpiresAt.After(s.now()) {
		return nil, ErrExpiredToken
	}
	return &sess, nil
}
