// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"
)

//go:embed messages/*.json
var messagesFS embed.FS

const (
	defaultLocale = "en"
	kmToMiles     = 0.621371
)

// Bundle holds translated UI strings for a single locale with English fallback.
type Bundle struct {
	locale   string
	messages map[string]string
	fallback map[string]string
}

func loadJSON(locale string) (map[string]string, error) {
	data, err := messagesFS.ReadFile(fmt.Sprintf("messages/%s.json", locale))
	if err != nil {
		return nil, err
	}
	var out map[string]string
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("failed to parse messages/%s.json: %w", locale, err)
	}
	return out, nil
}

// NormaliseLocale reduces a BCP-47 locale tag to lowercase base form (e.g. "en-GB" -> "en-gb").
func NormaliseLocale(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return defaultLocale
	}
	s = strings.ReplaceAll(s, "_", "-")
	return s
}

// Load returns a message bundle for locale, falling back to English if unavailable.
func Load(locale string) (*Bundle, error) {
	fallback, err := loadJSON(defaultLocale)
	if err != nil {
		return nil, fmt.Errorf("failed to load default locale %q: %w", defaultLocale, err)
	}
	norm := NormaliseLocale(locale)
	msgs := fallback
	resolved := defaultLocale
	if norm != defaultLocale {
		if m, err := loadJSON(norm); err == nil {
			msgs = m
			resolved = norm
		} else if base, _, ok := strings.Cut(norm, "-"); ok {
			if m, err := loadJSON(base); err == nil {
				msgs = m
				resolved = base
			}
		}
	}
	return &Bundle{
		locale:   resolved,
		messages: msgs,
		fallback: fallback,
	}, nil
}

// Locale returns the resolved locale code.
func (b *Bundle) Locale() string {
	if b == nil || b.locale == "" {
		return defaultLocale
	}
	return b.locale
}

// T looks up a message key, falling back to English and finally the key itself.
func (b *Bundle) T(key string) string {
	if b != nil {
		if v, ok := b.messages[key]; ok {
			return v
		}
		if v, ok := b.fallback[key]; ok {
			return v
		}
	}
	return key
}

// FormatTime formats t in the given IANA timezone (falling back to UTC if empty or invalid).
func FormatTime(t time.Time, tz string) string {
	loc := time.UTC
	if trimmed := strings.TrimSpace(tz); trimmed != "" {
		if loaded, err := time.LoadLocation(trimmed); err == nil {
			loc = loaded
		}
	}
	return t.In(loc).Format("2006-01-02 15:04 MST")
}

// FormatDistance formats a distance in kilometres using metric ("km") or imperial ("mi").
func FormatDistance(km float64, unitSystem string) string {
	if strings.EqualFold(strings.TrimSpace(unitSystem), "imperial") {
		return fmt.Sprintf("%.1f mi", km*kmToMiles)
	}
	return fmt.Sprintf("%.1f km", km)
}

// FuncMap returns template helpers for translation, timezone formatting, and distances.
func FuncMap(b *Bundle) template.FuncMap {
	return template.FuncMap{
		"t":           b.T,
		"fmtTime":     FormatTime,
		"fmtDistance": FormatDistance,
	}
}
