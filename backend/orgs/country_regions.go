// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package orgs

import (
	"sort"
	"strings"
)

// CountryRegionSpec defines the data residency mapping for an ISO 3166-1 alpha-2 country code.
type CountryRegionSpec struct {
	CountryCode                 string `json:"countryCode"`
	CountryName                 string `json:"countryName"`
	GCPRegion                   string `json:"gcpRegion,omitempty"`
	FallbackPod                 string `json:"fallbackPod"` // "nam" | "eur" | "apj"
	Subdomain                   string `json:"subdomain,omitempty"`
	SupportsNativeDomainMapping bool   `json:"supportsNativeDomainMapping"`
	Live                        bool   `json:"live"`
	Tier                        int    `json:"tier,omitempty"` // 1 (standard) | 2 (higher regional unit cost)
}

var nativeDomainMappingRegions = map[string]bool{
	"asia-east1":      true,
	"asia-northeast1": true,
	"asia-southeast1": true,
	"europe-north1":   true,
	"europe-west1":    true,
	"europe-west4":    true,
	"us-central1":     true,
	"us-east1":        true,
	"us-east4":        true,
	"us-west1":        true,
}

var countryRegistry = map[string]CountryRegionSpec{
	// Live sovereign single-country pods
	"CA": {CountryCode: "CA", CountryName: "Canada", GCPRegion: "northamerica-northeast2", FallbackPod: "nam", Subdomain: "ca.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: true, Tier: 1},
	"BE": {CountryCode: "BE", CountryName: "Belgium", GCPRegion: "europe-west1", FallbackPod: "eur", Subdomain: "be.beeswarmmap.org", SupportsNativeDomainMapping: true, Live: true, Tier: 1},
	"SG": {CountryCode: "SG", CountryName: "Singapore", GCPRegion: "asia-southeast1", FallbackPod: "apj", Subdomain: "sg.beeswarmmap.org", SupportsNativeDomainMapping: true, Live: true, Tier: 1},

	// Provisionable on-demand country pods (GCP region exists)
	"US": {CountryCode: "US", CountryName: "United States", GCPRegion: "us-east1", FallbackPod: "nam", Subdomain: "us.beeswarmmap.org", SupportsNativeDomainMapping: true, Live: false, Tier: 1},
	"MX": {CountryCode: "MX", CountryName: "Mexico", GCPRegion: "northamerica-south1", FallbackPod: "nam", Subdomain: "mx.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"BR": {CountryCode: "BR", CountryName: "Brazil", GCPRegion: "southamerica-east1", FallbackPod: "nam", Subdomain: "br.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"CL": {CountryCode: "CL", CountryName: "Chile", GCPRegion: "southamerica-west1", FallbackPod: "nam", Subdomain: "cl.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"GB": {CountryCode: "GB", CountryName: "United Kingdom", GCPRegion: "europe-west2", FallbackPod: "eur", Subdomain: "gb.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"DE": {CountryCode: "DE", CountryName: "Germany", GCPRegion: "europe-west3", FallbackPod: "eur", Subdomain: "de.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"NL": {CountryCode: "NL", CountryName: "Netherlands", GCPRegion: "europe-west4", FallbackPod: "eur", Subdomain: "nl.beeswarmmap.org", SupportsNativeDomainMapping: true, Live: false, Tier: 1},
	"CH": {CountryCode: "CH", CountryName: "Switzerland", GCPRegion: "europe-west6", FallbackPod: "eur", Subdomain: "ch.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"IT": {CountryCode: "IT", CountryName: "Italy", GCPRegion: "europe-west8", FallbackPod: "eur", Subdomain: "it.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"FR": {CountryCode: "FR", CountryName: "France", GCPRegion: "europe-west9", FallbackPod: "eur", Subdomain: "fr.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"ES": {CountryCode: "ES", CountryName: "Spain", GCPRegion: "europe-southwest1", FallbackPod: "eur", Subdomain: "es.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"PL": {CountryCode: "PL", CountryName: "Poland", GCPRegion: "europe-central2", FallbackPod: "eur", Subdomain: "pl.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"FI": {CountryCode: "FI", CountryName: "Finland", GCPRegion: "europe-north1", FallbackPod: "eur", Subdomain: "fi.beeswarmmap.org", SupportsNativeDomainMapping: true, Live: false, Tier: 1},
	"SE": {CountryCode: "SE", CountryName: "Sweden", GCPRegion: "europe-north2", FallbackPod: "eur", Subdomain: "se.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"ZA": {CountryCode: "ZA", CountryName: "South Africa", GCPRegion: "africa-south1", FallbackPod: "eur", Subdomain: "za.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"IL": {CountryCode: "IL", CountryName: "Israel", GCPRegion: "me-west1", FallbackPod: "eur", Subdomain: "il.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"QA": {CountryCode: "QA", CountryName: "Qatar", GCPRegion: "me-central1", FallbackPod: "eur", Subdomain: "qa.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"SA": {CountryCode: "SA", CountryName: "Saudi Arabia", GCPRegion: "me-central2", FallbackPod: "eur", Subdomain: "sa.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"AU": {CountryCode: "AU", CountryName: "Australia", GCPRegion: "australia-southeast1", FallbackPod: "apj", Subdomain: "au.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"JP": {CountryCode: "JP", CountryName: "Japan", GCPRegion: "asia-northeast1", FallbackPod: "apj", Subdomain: "jp.beeswarmmap.org", SupportsNativeDomainMapping: true, Live: false, Tier: 1},
	"KR": {CountryCode: "KR", CountryName: "South Korea", GCPRegion: "asia-northeast3", FallbackPod: "apj", Subdomain: "kr.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"TW": {CountryCode: "TW", CountryName: "Taiwan", GCPRegion: "asia-east1", FallbackPod: "apj", Subdomain: "tw.beeswarmmap.org", SupportsNativeDomainMapping: true, Live: false, Tier: 1},
	"HK": {CountryCode: "HK", CountryName: "Hong Kong", GCPRegion: "asia-east2", FallbackPod: "apj", Subdomain: "hk.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},
	"IN": {CountryCode: "IN", CountryName: "India", GCPRegion: "asia-south1", FallbackPod: "apj", Subdomain: "in.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 1},
	"ID": {CountryCode: "ID", CountryName: "Indonesia", GCPRegion: "asia-southeast2", FallbackPod: "apj", Subdomain: "id.beeswarmmap.org", SupportsNativeDomainMapping: false, Live: false, Tier: 2},

	// Representative countries with no local GCP region yet (route cleanly to nearest fallback pod)
	"NZ": {CountryCode: "NZ", CountryName: "New Zealand", FallbackPod: "apj", Live: false},
	"KE": {CountryCode: "KE", CountryName: "Kenya", FallbackPod: "eur", Live: false},
	"NG": {CountryCode: "NG", CountryName: "Nigeria", FallbackPod: "eur", Live: false},
	"AR": {CountryCode: "AR", CountryName: "Argentina", FallbackPod: "nam", Live: false},
	"CO": {CountryCode: "CO", CountryName: "Colombia", FallbackPod: "nam", Live: false},
}

// ResolveCountryResidency returns the residency mapping for an ISO-2 country code.
// Unknown codes return a safe fallback with empty GCPRegion.
func ResolveCountryResidency(isoCode string) (CountryRegionSpec, bool) {
	code := strings.ToUpper(strings.TrimSpace(isoCode))
	spec, ok := countryRegistry[code]
	if !ok {
		return CountryRegionSpec{CountryCode: code, FallbackPod: "nam"}, false
	}
	spec.SupportsNativeDomainMapping = spec.GCPRegion != "" && nativeDomainMappingRegions[spec.GCPRegion]
	return spec, true
}

// ListCountryResidencySpecs returns all registered country residency specs sorted by country code.
func ListCountryResidencySpecs() []CountryRegionSpec {
	out := make([]CountryRegionSpec, 0, len(countryRegistry))
	for _, spec := range countryRegistry {
		spec.SupportsNativeDomainMapping = spec.GCPRegion != "" && nativeDomainMappingRegions[spec.GCPRegion]
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CountryCode < out[j].CountryCode })
	return out
}

// DomainMethod returns "cloud-run-mapping" when supported natively, else "firebase-hosting".
func (s CountryRegionSpec) DomainMethod() string {
	if s.SupportsNativeDomainMapping {
		return "cloud-run-mapping"
	}
	return "firebase-hosting"
}
