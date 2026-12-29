// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package models

import "time"

// GeoPoint represents a WGS-84 latitude/longitude pair.
type GeoPoint struct {
	Lat float64 `firestore:"lat" json:"lat"`
	Lng float64 `firestore:"lng" json:"lng"`
}

// ServiceArea defines an organisation's coverage as a radius or GeoJSON-style polygon ring.
type ServiceArea struct {
	Type     string     `firestore:"type" json:"type"` // "radius" | "polygon"
	Center   GeoPoint   `firestore:"center" json:"center"`
	RadiusKm float64    `firestore:"radiusKm,omitempty" json:"radiusKm,omitempty"`
	Polygon  []GeoPoint `firestore:"polygon,omitempty" json:"polygon,omitempty"`
}

// IntakeConfig holds optional org-level intake banners and warnings.
type IntakeConfig struct {
	SafetyBanner      string   `firestore:"safetyBanner,omitempty" json:"safetyBanner,omitempty"`
	FeeNotice         string   `firestore:"feeNotice,omitempty" json:"feeNotice,omitempty"`
	EnableHeightField bool     `firestore:"enableHeightField,omitempty" json:"enableHeightField,omitempty"`
	RegionalWarnings  []string `firestore:"regionalWarnings,omitempty" json:"regionalWarnings,omitempty"`
}

// Organization models a non-PII tenant record stored in swarmmap-core.
type Organization struct {
	ID                   string          `firestore:"id" json:"id"`
	Slug                 string          `firestore:"slug" json:"slug"`
	Name                 string          `firestore:"name" json:"name"`
	OrgType              string          `firestore:"orgType" json:"orgType"`
	ParentOrgID          string          `firestore:"parentOrgID,omitempty" json:"parentOrgID,omitempty"`
	Status               string          `firestore:"status" json:"status"` // "pending" | "verified" | "suspended"
	IsTest               bool            `firestore:"isTest,omitempty" json:"isTest,omitempty"`
	DataRegion           string          `firestore:"dataRegion" json:"dataRegion"` // "nam" | "eur" | "apj"
	PreferredCountry     string          `firestore:"preferredCountry,omitempty" json:"preferredCountry,omitempty"`
	RequestLocalHosting  bool            `firestore:"requestLocalHosting,omitempty" json:"requestLocalHosting,omitempty"`
	Website              string          `firestore:"website,omitempty" json:"website,omitempty"`
	DisableGlobalAI      bool            `firestore:"disableGlobalAI,omitempty" json:"disableGlobalAI,omitempty"`
	DefaultCenter        GeoPoint        `firestore:"defaultCenter" json:"defaultCenter"`
	DefaultZoom          int             `firestore:"defaultZoom" json:"defaultZoom"`
	Timezone             string          `firestore:"timezone" json:"timezone"`
	Locale               string          `firestore:"locale" json:"locale"`
	UnitSystem           string          `firestore:"unitSystem" json:"unitSystem"` // "metric" | "imperial"
	RetentionDays        int             `firestore:"retentionDays" json:"retentionDays"`
	ShareAnonymisedStats *bool           `firestore:"shareAnonymisedStats,omitempty" json:"shareAnonymisedStats,omitempty"`
	ServiceArea          ServiceArea     `firestore:"serviceArea" json:"serviceArea"`
	ContactEmail         string          `firestore:"contactEmail" json:"contactEmail"`
	TermsURL             string          `firestore:"termsURL,omitempty" json:"termsURL,omitempty"`
	TermsText            string          `firestore:"termsText,omitempty" json:"termsText,omitempty"`
	TermsFileName        string          `firestore:"termsFileName,omitempty" json:"termsFileName,omitempty"`
	TermsDocURL          string          `firestore:"termsDocURL,omitempty" json:"termsDocURL,omitempty"`
	TermsUpdatedAt       time.Time       `firestore:"termsUpdatedAt,omitempty" json:"termsUpdatedAt,omitempty"`
	FeatureFlags         map[string]bool `firestore:"featureFlags,omitempty" json:"featureFlags,omitempty"`
	IntakeConfig         IntakeConfig    `firestore:"intakeConfig,omitempty" json:"intakeConfig,omitempty"`
	SchemaVersion        int             `firestore:"schemaVersion" json:"schemaVersion"`
}

// SharesAnonymisedStats reports whether the club contributes zero-PII integer counts
// to coarse regional/world heatmap rollups (default true; explicit false opts out).
func (o Organization) SharesAnonymisedStats() bool {
	return o.ShareAnonymisedStats == nil || *o.ShareAnonymisedStats
}

// Membership links a user to an organisation in a regional database.
type Membership struct {
	UserID        string    `firestore:"userID" json:"userID"`
	OrgID         string    `firestore:"orgID" json:"orgID"`
	Role          string    `firestore:"role" json:"role"`     // "collector" | "org_admin"
	Status        string    `firestore:"status" json:"status"` // "pending" | "approved"
	AlertRadiusKm float64   `firestore:"alertRadiusKm" json:"alertRadiusKm"`
	NotifyEmail   bool      `firestore:"notifyEmail" json:"notifyEmail"`
	NotifyPush    bool      `firestore:"notifyPush" json:"notifyPush"`
	CreatedAt     time.Time `firestore:"createdAt" json:"createdAt"`
	SchemaVersion int       `firestore:"schemaVersion" json:"schemaVersion"`
}

// TestOrganizations returns one verified validation test club for each region (nam, eur, apj).
func TestOrganizations() []Organization {
	return []Organization{
		{
			ID:            "org-test-nam-toronto",
			Slug:          "toronto-test-club",
			Name:          "Toronto Test Beekeepers Club",
			OrgType:       "Club",
			Status:        "verified",
			IsTest:        true,
			DataRegion:    "nam",
			DefaultCenter: GeoPoint{Lat: 43.6532, Lng: -79.3832},
			DefaultZoom:   11,
			Timezone:      "America/Toronto",
			Locale:        "en-CA",
			UnitSystem:    "metric",
			RetentionDays: 30,
			ServiceArea: ServiceArea{
				Type:     "radius",
				Center:   GeoPoint{Lat: 43.6532, Lng: -79.3832},
				RadiusKm: 50,
			},
			ContactEmail:  "nam-test@example.com",
			SchemaVersion: 1,
		},
		{
			ID:            "org-test-eur-london",
			Slug:          "london-test-club",
			Name:          "London Test Beekeepers Association",
			OrgType:       "Association",
			Status:        "verified",
			IsTest:        true,
			DataRegion:    "eur",
			DefaultCenter: GeoPoint{Lat: 51.5074, Lng: -0.1278},
			DefaultZoom:   11,
			Timezone:      "Europe/London",
			Locale:        "en-GB",
			UnitSystem:    "metric",
			RetentionDays: 30,
			ServiceArea: ServiceArea{
				Type:     "radius",
				Center:   GeoPoint{Lat: 51.5074, Lng: -0.1278},
				RadiusKm: 50,
			},
			ContactEmail:  "eur-test@example.com",
			SchemaVersion: 1,
		},
		{
			ID:            "org-test-apj-sydney",
			Slug:          "sydney-test-club",
			Name:          "Sydney Test Apiarists Society",
			OrgType:       "Society",
			Status:        "verified",
			IsTest:        true,
			DataRegion:    "apj",
			DefaultCenter: GeoPoint{Lat: -33.8688, Lng: 151.2093},
			DefaultZoom:   11,
			Timezone:      "Australia/Sydney",
			Locale:        "en-AU",
			UnitSystem:    "metric",
			RetentionDays: 30,
			ServiceArea: ServiceArea{
				Type:     "radius",
				Center:   GeoPoint{Lat: -33.8688, Lng: 151.2093},
				RadiusKm: 50,
			},
			ContactEmail:  "apj-test@example.com",
			SchemaVersion: 1,
		},
	}
}
