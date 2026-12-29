// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

// ContextKey is a custom type for context keys to avoid collisions.
type ContextKey string

const SessionContextKey ContextKey = "session"

// SecurityHeaders is a middleware that adds security-related headers to the response.
func (h *Handlers) SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

		// Only set HSTS if not on localhost
		if !strings.HasPrefix(r.Host, "localhost") && !strings.HasPrefix(r.Host, "127.0.0.1") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}

		// Content Security Policy
		// Allow self, Google Fonts, FontAwesome, Mapbox, and Nominatim fallback
		assetsURL := ""
		if h.FrontendAssetsURL != "" {
			assetsURL = " " + h.FrontendAssetsURL
		}

		csp := "default-src 'self'; " +
			"script-src 'self' 'unsafe-inline' blob: https://unpkg.com https://challenges.cloudflare.com https://api.mapbox.com https://*.mapbox.com" + assetsURL + "; " +
			"style-src 'self' 'unsafe-inline' https://unpkg.com https://fonts.googleapis.com https://cdnjs.cloudflare.com https://api.mapbox.com https://*.mapbox.com" + assetsURL + "; " +
			"font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com https://tiles.openfreemap.org https://api.mapbox.com https://*.mapbox.com" + assetsURL + "; " +
			"img-src 'self' data: blob: https://tiles.openfreemap.org https://api.mapbox.com https://*.mapbox.com https://*.tiles.mapbox.com https://*.googleapis.com https://*.gstatic.com" + assetsURL + "; " +
			"connect-src 'self' https://tiles.openfreemap.org https://api.geoapify.com https://nominatim.openstreetmap.org https://api.mapbox.com https://*.mapbox.com https://*.tiles.mapbox.com https://events.mapbox.com" + assetsURL + "; " +
			"worker-src 'self' blob: https://unpkg.com https://api.mapbox.com https://*.mapbox.com" + assetsURL + "; " +
			"child-src 'self' blob: https://unpkg.com https://challenges.cloudflare.com https://api.mapbox.com https://*.mapbox.com" + assetsURL + "; " +
			"frame-src 'self' https://challenges.cloudflare.com; " +
			"media-src 'self' https://*.googleapis.com" + assetsURL + "; " +
			"frame-ancestors 'none';"

		w.Header().Set("Content-Security-Policy", csp)

		next.ServeHTTP(w, r)
	})
}

// RequireAuth is a middleware that checks for a valid session.
func (h *Handlers) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := h.getSession(r)
		if session == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}

		// Add session to context for downstream handlers
		ctx := context.WithValue(r.Context(), SessionContextKey, session)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WithSession is a middleware that populates the session in the context if it exists, but does not require it.
func (h *Handlers) WithSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := h.getSession(r)
		if session != nil {
			ctx := context.WithValue(r.Context(), SessionContextKey, session)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handlers) RequireRole(role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := r.Context().Value(SessionContextKey).(*models.Session)
		if !ok {
			// This should not happen if RequireAuth is used first, but as a safeguard:
			slog.Error("Could not retrieve session from context")
			http.Error(w, "Could not retrieve session from context", http.StatusInternalServerError)
			return
		}

		// Role hierarchy: site_admin can access everything
		if session.Role == "site_admin" {
			next.ServeHTTP(w, r)
			return
		}

		// collector_admin can access collector management functions
		if session.Role == "collector_admin" && (role == "collector_admin" || role == "collector") {
			next.ServeHTTP(w, r)
			return
		}

		// Regular role check
		if session.Role == role {
			next.ServeHTTP(w, r)
			return
		}

		http.Error(w, "Forbidden", http.StatusForbidden)
	})
}

// VerifyCSRF is a middleware that checks for a valid CSRF token in POST requests.
func (h *Handlers) VerifyCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}

		// Limit request body size to prevent memory exhaustion (G120).
		// Allow up to ~2.5MB on the club settings multipart form (2MB terms PDF + fields).
		maxBody := int64(1 << 20)
		if r.URL.Path == "/collector_admin/settings" {
			maxBody = maxClubTermsUploadBytes + 512<<10
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)

		session, ok := r.Context().Value(SessionContextKey).(*models.Session)
		if !ok || session == nil {
			// If no session, we might still want to check CSRF for public forms
			// For now, only enforced for authenticated routes.
			next.ServeHTTP(w, r)
			return
		}

		token := r.Header.Get("X-CSRF-Token")
		if token == "" {
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
				if err := r.ParseMultipartForm(maxBody); err != nil { // #nosec G120 -- bounded by http.MaxBytesReader above
					slog.Debug("Error parsing multipart form in VerifyCSRF", "error", err)
				}
			} else if err := r.ParseForm(); err != nil {
				// Explicitly parse form to satisfy G120
				slog.Debug("Error parsing form in VerifyCSRF", "error", err)
			}
			token = r.FormValue("csrf_token")
		}

		if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(session.CSRFToken)) != 1 {
			slog.Warn("CSRF token mismatch or missing", "userID", h.sanitize(session.UserID)) // #nosec G706
			http.Error(w, "Invalid CSRF token", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// VerifyTokenVersion checks the stateless session's TokenVersion against Firestore
// on sensitive mutations so revoked sessions are rejected immediately.
func (h *Handlers) VerifyTokenVersion(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := r.Context().Value(SessionContextKey).(*models.Session)
		if !ok || session == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if h.Store == nil || session.Username == "" {
			next.ServeHTTP(w, r)
			return
		}
		user, err := h.Store.GetUserByEmail(r.Context(), session.Username)
		if err != nil {
			slog.Error("Failed to verify user token version", "error", err, "userID", h.sanitize(session.UserID)) // #nosec G706
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if user == nil || user.TokenVersion != session.TokenVersion {
			slog.Warn("Session tokenVersion mismatch; rejecting stale session", "userID", h.sanitize(session.UserID)) // #nosec G706
			http.Error(w, "Session revoked", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handlers) getSession(r *http.Request) *models.Session {
	cookie, err := r.Cookie("session")
	if err != nil || cookie.Value == "" {
		return nil
	}

	if h.SessionSigner != nil {
		session, err := h.SessionSigner.Verify(cookie.Value)
		if err != nil {
			return nil
		}
		return session
	}

	session, err := h.Store.GetSession(r.Context(), cookie.Value)
	if err != nil {
		return nil
	}

	// Check if session is expired
	if session.ExpiresAt.Before(time.Now()) {
		if err := h.Store.DeleteSession(r.Context(), cookie.Value); err != nil {
			slog.Error("Failed to delete expired session", "error", err)
		}
		return nil
	}

	return session
}

type rateLimitEntry struct {
	count   int
	resetAt time.Time
}

// NewRateLimitMiddleware returns a fixed-window per-IP rate limiter middleware.
func NewRateLimitMiddleware(maxReqs int, window time.Duration) func(http.Handler) http.Handler {
	var mu sync.Mutex
	buckets := make(map[string]rateLimitEntry)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r)
			now := time.Now()

			mu.Lock()
			if len(buckets) > 1024 {
				for k, v := range buckets {
					if now.After(v.resetAt) {
						delete(buckets, k)
					}
				}
			}
			entry, exists := buckets[ip]
			if !exists || now.After(entry.resetAt) {
				entry = rateLimitEntry{count: 0, resetAt: now.Add(window)}
			}
			if entry.count >= maxReqs {
				mu.Unlock()
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}
			entry.count++
			buckets[ip] = entry
			mu.Unlock()

			next.ServeHTTP(w, r)
		})
	}
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		// On Cloud Run, the Google Front End appends the real client IP on the right;
		// taking the leftmost entry lets callers spoof arbitrary rate-limit buckets.
		if idx := strings.LastIndexByte(xff, ','); idx >= 0 {
			return strings.TrimSpace(xff[idx+1:])
		}
		return strings.TrimSpace(xff)
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
