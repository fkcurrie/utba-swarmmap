// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package analytics

import (
	"net/url"
	"strings"
	"unicode"
)

const (
	EventTypePageView = "page_view"
	EventTypeClick    = "click"
	maxKeyLen         = 64
)

// AllowedPages lists the only route keys accepted for page_view events.
var AllowedPages = map[string]bool{
	"home":       true,
	"map":        true,
	"about":      true,
	"register":   true,
	"terms":      true,
	"privacy":    true,
	"club_terms": true,
	"changelog":  true,
	"login":      true,
	"dashboard":  true,
}

// AllowedClicks lists the only action keys accepted for click events.
var AllowedClicks = map[string]bool{
	// Public & conversion clicks
	"open_live_map":       true,
	"report_swarm_open":   true,
	"report_swarm_submit": true,
	"club_setup_open":     true,
	"club_setup_submit":   true,
	"become_collector":    true,
	"find_hub":            true,
	"club_terms_click":    true,
	"docs_click":          true,
	"github_click":        true,
	// Collector field actions
	"claim_swarm":      true,
	"directions_click": true,
	"call_reporter":    true,
	"mark_captured":    true,
}

// AllowedReferrers lists the coarse referrer buckets accepted for page_view events.
var AllowedReferrers = map[string]bool{
	"direct": true,
	"search": true,
	"social": true,
	"other":  true,
}

// GeoInfo contains strictly coarse, non-PII location and network metadata.
// Raw IP addresses are never stored or returned.
type GeoInfo struct {
	Country string
	Region  string
	City    string
	ISP     string
}

// EventRecord represents a single validated anonymous analytics increment.
type EventRecord struct {
	Type     string
	Key      string
	Referrer string
	Geo      GeoInfo
}

// NamedCount holds a display label and its aggregated count.
type NamedCount struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// Summary holds aggregated anonymous metrics for a requested date range.
type Summary struct {
	TotalPageViews int64            `json:"totalPageViews"`
	TotalClicks    int64            `json:"totalClicks"`
	DailyPageViews map[string]int64 `json:"dailyPageViews"`
	Pages          []NamedCount     `json:"pages"`
	Clicks         []NamedCount     `json:"clicks"`
	Referrers      []NamedCount     `json:"referrers"`
	Countries      []NamedCount     `json:"countries"`
	Regions        []NamedCount     `json:"regions"`
	Cities         []NamedCount     `json:"cities"`
	ISPs           []NamedCount     `json:"isps"`
}

var botSubstrings = []string{
	"bot", "spider", "crawl", "slurp", "mediapartners",
	"pingdom", "uptimerobot", "statuscake", "datadog", "newrelic",
	"headlesschrome", "phantomjs", "lighthouse", "pagespeed",
	"curl/", "wget/", "python-requests", "go-http-client", "axios/",
}

// IsBotUserAgent returns true for obvious crawlers, uptime probes, and HTTP clients.
func IsBotUserAgent(ua string) bool {
	lower := strings.ToLower(strings.TrimSpace(ua))
	if lower == "" {
		return true
	}
	for _, token := range botSubstrings {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

var searchDomains = []string{
	"google.", "bing.com", "duckduckgo.com", "yahoo.", "ecosia.org",
	"startpage.com", "brave.com", "qwant.com", "yandex.", "baidu.com",
}

var socialDomains = []string{
	"facebook.com", "fb.com", "instagram.com", "twitter.com", "x.com",
	"t.co", "reddit.com", "linkedin.com", "threads.net", "bsky.app",
	"mastodon.", "tiktok.com", "youtube.com", "youtu.be", "nextdoor.com",
	"whatsapp.com", "pinterest.com",
}

// NormalizeReferrerCategory collapses a category or referrer URL into direct/search/social/other.
// Full URLs are never retained.
func NormalizeReferrerCategory(raw string) string {
	val := strings.ToLower(strings.TrimSpace(raw))
	if val == "" || val == "direct" {
		return "direct"
	}
	if AllowedReferrers[val] {
		return val
	}
	host := val
	if strings.Contains(val, "://") {
		if u, err := url.Parse(val); err == nil && u.Hostname() != "" {
			host = strings.ToLower(u.Hostname())
		}
	}
	for _, d := range searchDomains {
		if strings.Contains(host, d) {
			return "search"
		}
	}
	for _, d := range socialDomains {
		if strings.Contains(host, d) {
			return "social"
		}
	}
	return "other"
}

// SanitizeCounterKey makes a coarse label safe for use as a Firestore map key.
func SanitizeCounterKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if unicode.IsControl(r) {
			continue
		}
		switch r {
		case '.', '/', '\\', '~', '*', '[', ']', '$', '`':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	cleaned := strings.Join(strings.Fields(b.String()), " ")
	if len(cleaned) > maxKeyLen {
		cleaned = strings.TrimSpace(cleaned[:maxKeyLen])
	}
	return cleaned
}
