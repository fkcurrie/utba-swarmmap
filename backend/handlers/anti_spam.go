// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
)

const (
	phoneThrottleWindow  = time.Hour
	phoneThrottleMax     = 3
	duplicateWindow      = time.Hour
	duplicateRadiusMeter = 200.0
	minPhoneDigits       = 7
)

// normalisePhoneDigits strips formatting so "+1 (416) 555-0199" and "14165550199" match.
func normalisePhoneDigits(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// haversineMeters returns the great-circle distance between two coordinates in metres.
func haversineMeters(lat1, lng1, lat2, lng2 float64) float64 {
	const earthRadiusMeters = 6371000.0
	dLat := (lat2 - lat1) * math.Pi / 180.0
	dLng := (lng2 - lng1) * math.Pi / 180.0
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(lat1*math.Pi/180.0)*math.Cos(lat2*math.Pi/180.0)*
			math.Sin(dLng/2)*math.Sin(dLng/2)
	return earthRadiusMeters * 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))
}

func phoneMatchKey(raw string) string {
	d := normalisePhoneDigits(raw)
	if len(d) == 11 && strings.HasPrefix(d, "1") {
		return d[1:]
	}
	return d
}

// evaluateSwarmSpam checks recent reports for repeat phone flooding (hard limit)
// and nearby active clusters reported within the last hour (soft warning flag).
func evaluateSwarmSpam(existing []models.SwarmReport, phone string, lat, lng float64, now time.Time) (rateLimited bool, possibleDuplicate bool) {
	digits := phoneMatchKey(phone)
	phoneCount := 0
	for _, s := range existing {
		if s.ReportedTimestamp.IsZero() {
			continue
		}
		age := now.Sub(s.ReportedTimestamp)
		if age < 0 || age > phoneThrottleWindow && age > duplicateWindow {
			continue
		}
		if len(digits) >= minPhoneDigits && age <= phoneThrottleWindow {
			if phoneMatchKey(s.ReporterPhone) == digits {
				phoneCount++
			}
		}
		if s.Status != "Spam" && s.Status != "Captured" && age <= duplicateWindow {
			if haversineMeters(lat, lng, s.Latitude, s.Longitude) <= duplicateRadiusMeter {
				possibleDuplicate = true
			}
		}
	}
	if phoneCount >= phoneThrottleMax {
		rateLimited = true
	}
	return rateLimited, possibleDuplicate
}

// verifyTurnstileIfEnabled validates a Turnstile token when TurnstileVerifier is configured.
// Returns (0, "") on success or when Turnstile is disabled.
func (h *Handlers) verifyTurnstileIfEnabled(r *http.Request, token string) (int, string) {
	if h.TurnstileVerifier == nil {
		return 0, ""
	}
	ok, err := h.TurnstileVerifier.Verify(r.Context(), strings.TrimSpace(token), clientIP(r))
	if err != nil {
		slog.Error("Turnstile verification error", "error", err)
		return http.StatusBadGateway, "Verification service unavailable"
	}
	if !ok {
		return http.StatusForbidden, "Bot verification failed"
	}
	return 0, ""
}
