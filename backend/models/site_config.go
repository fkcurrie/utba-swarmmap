// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package models

// SiteConfig holds operator-configurable branding, map defaults, and legal contact details.
type SiteConfig struct {
	AppName      string
	Tagline      string
	OriginLabel  string
	ContactEmail string
	DSAREmail    string
	DefaultLat   float64
	DefaultLng   float64
	DefaultZoom  int
}

// DefaultSiteConfig returns neutral, non-branded defaults suitable for global deployment.
func DefaultSiteConfig() SiteConfig {
	return SiteConfig{
		AppName:      "SwarmMap",
		Tagline:      "Report and coordinate honeybee swarm collection.",
		OriginLabel:  "Community Beekeeper Network",
		ContactEmail: "contact@example.com",
		DSAREmail:    "privacy@example.com",
		DefaultLat:   43.6532,
		DefaultLng:   -79.3832,
		DefaultZoom:  11,
	}
}
