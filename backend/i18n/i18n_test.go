// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package i18n

import (
	"testing"
	"time"
)

func TestBundleLoadAndTranslate(t *testing.T) {
	b, err := Load("en-GB")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if b.Locale() != "en" {
		t.Errorf("expected fallback locale en, got %q", b.Locale())
	}
	if got := b.T("nav.about"); got != "About" {
		t.Errorf("expected About, got %q", got)
	}
	if got := b.T("nonexistent.key"); got != "nonexistent.key" {
		t.Errorf("expected raw key fallback, got %q", got)
	}

	bUnknown, err := Load("zz-ZZ")
	if err != nil {
		t.Fatalf("Load unknown failed: %v", err)
	}
	if bUnknown.Locale() != "en" {
		t.Errorf("expected en fallback for unknown locale, got %q", bUnknown.Locale())
	}
}

func TestFormatTime(t *testing.T) {
	ts := time.Date(2026, 7, 15, 12, 0, 0, 0, time.UTC)

	if got := FormatTime(ts, "America/Toronto"); got != "2026-07-15 08:00 EDT" {
		t.Errorf("Toronto DST mismatch: got %q", got)
	}
	if got := FormatTime(ts, "Australia/Sydney"); got != "2026-07-15 22:00 AEST" {
		t.Errorf("Sydney mismatch: got %q", got)
	}
	if got := FormatTime(ts, "Invalid/Zone"); got != "2026-07-15 12:00 UTC" {
		t.Errorf("invalid timezone should fall back to UTC, got %q", got)
	}
}

func TestFormatDistance(t *testing.T) {
	if got := FormatDistance(10.0, "metric"); got != "10.0 km" {
		t.Errorf("metric mismatch: got %q", got)
	}
	if got := FormatDistance(10.0, "imperial"); got != "6.2 mi" {
		t.Errorf("imperial mismatch: got %q", got)
	}
	if got := FormatDistance(5.5, ""); got != "5.5 km" {
		t.Errorf("default unit should be metric, got %q", got)
	}
}
