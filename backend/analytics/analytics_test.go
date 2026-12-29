// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package analytics

import (
	"net"
	"net/http/httptest"
	"testing"
)

type stubGeoResolver struct {
	info GeoInfo
}

func (s stubGeoResolver) Lookup(_ net.IP) GeoInfo { return s.info }

func TestIsBotUserAgent(t *testing.T) {
	for _, ua := range []string{"", "Googlebot/2.1", "curl/8.5.0", "Mozilla/5.0 HeadlessChrome/120.0", "UptimeRobot/2.0"} {
		if !IsBotUserAgent(ua) {
			t.Errorf("expected bot UA for %q", ua)
		}
	}
	for _, ua := range []string{
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
	} {
		if IsBotUserAgent(ua) {
			t.Errorf("expected human UA for %q", ua)
		}
	}
}

func TestNormalizeReferrerCategory(t *testing.T) {
	cases := map[string]string{
		"":                               "direct",
		"direct":                         "direct",
		"https://www.google.ca/search?q": "search",
		"https://duckduckgo.com/":        "search",
		"https://www.facebook.com/share": "social",
		"https://bsky.app/profile/test":  "social",
		"https://example.org/blog":       "other",
		"other":                          "other",
	}
	for in, want := range cases {
		if got := NormalizeReferrerCategory(in); got != want {
			t.Errorf("NormalizeReferrerCategory(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSanitizeCounterKey(t *testing.T) {
	if got := SanitizeCounterKey("  St. John's / NL$  "); got != "St John's NL" {
		t.Errorf("unexpected sanitized key: %q", got)
	}
	long := "Rogers Cable Communications Inc. Autonomous System Very Long Name Over Sixty Four Characters"
	if got := SanitizeCounterKey(long); len(got) > maxKeyLen {
		t.Errorf("expected truncated key <= %d, got %d (%q)", maxKeyLen, len(got), got)
	}
}

func TestLookupFromRequestFallbackAndResolver(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/track_event", nil)
	req.Header.Set("CF-IPCountry", "CA")
	req.Header.Set("CF-Region-Code", "ON")
	req.Header.Set("CF-IPCity", "Toronto")

	got := LookupFromRequest(req, nil, "203.0.113.42")
	if got.Country != "CA" || got.Region != "CA-ON" || got.City != "Toronto (CA)" {
		t.Fatalf("unexpected CF fallback: %+v", got)
	}

	gclbReq := httptest.NewRequest("POST", "/api/track_event", nil)
	gclbReq.Header.Set("X-Client-Geo-Location", "GB,ENG,London")
	gotGCLB := LookupFromRequest(gclbReq, nil, "203.0.113.42")
	if gotGCLB.Country != "GB" || gotGCLB.Region != "GB-ENG" || gotGCLB.City != "London (GB)" {
		t.Fatalf("unexpected GCLB fallback: %+v", gotGCLB)
	}

	gotRes := LookupFromRequest(req, stubGeoResolver{info: GeoInfo{Country: "AU", Region: "AU-NSW", City: "Sydney, NSW (AU)", ISP: "Telstra"}}, "203.0.113.42")
	if gotRes.City != "Sydney, NSW (AU)" || gotRes.ISP != "Telstra" {
		t.Fatalf("expected resolver result to take precedence, got %+v", gotRes)
	}
}
