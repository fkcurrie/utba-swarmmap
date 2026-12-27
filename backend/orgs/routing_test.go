// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package orgs

import (
	"testing"

	"github.com/fkcurrie/utba-swarmmap/models"
)

func TestMatchOrganizations_RegionalAndTieBreak(t *testing.T) {
	testOrgs := models.TestOrganizations()

	// Toronto -> nam
	namRes := MatchOrganizations(models.GeoPoint{Lat: 43.6532, Lng: -79.3832}, testOrgs)
	if namRes.Uncovered || namRes.DataRegion != "nam" || len(namRes.MatchedOrgIDs) != 1 || namRes.MatchedOrgIDs[0] != "org-test-nam-toronto" {
		t.Fatalf("Toronto mismatch: %+v", namRes)
	}

	// London -> eur
	eurRes := MatchOrganizations(models.GeoPoint{Lat: 51.5074, Lng: -0.1278}, testOrgs)
	if eurRes.Uncovered || eurRes.DataRegion != "eur" || len(eurRes.MatchedOrgIDs) != 1 || eurRes.MatchedOrgIDs[0] != "org-test-eur-london" {
		t.Fatalf("London mismatch: %+v", eurRes)
	}

	// Sydney -> apj
	apjRes := MatchOrganizations(models.GeoPoint{Lat: -33.8688, Lng: 151.2093}, testOrgs)
	if apjRes.Uncovered || apjRes.DataRegion != "apj" || len(apjRes.MatchedOrgIDs) != 1 || apjRes.MatchedOrgIDs[0] != "org-test-apj-sydney" {
		t.Fatalf("Sydney mismatch: %+v", apjRes)
	}

	// Mid-Atlantic -> uncovered
	uncov := MatchOrganizations(models.GeoPoint{Lat: 30.0, Lng: -40.0}, testOrgs)
	if !uncov.Uncovered || len(uncov.MatchedOrgIDs) != 0 {
		t.Fatalf("expected uncovered report, got %+v", uncov)
	}

	// Cross-region border overlap tie-breaks to nearest centroid (never duplicates across regions).
	borderOrgs := []models.Organization{
		{
			ID: "org-nam-border", Status: "verified", DataRegion: "nam",
			DefaultCenter: models.GeoPoint{Lat: 49.0, Lng: -10.0},
			ServiceArea:   models.ServiceArea{Type: "radius", Center: models.GeoPoint{Lat: 49.0, Lng: -10.0}, RadiusKm: 200},
		},
		{
			ID: "org-eur-border", Status: "verified", DataRegion: "eur",
			DefaultCenter: models.GeoPoint{Lat: 49.0, Lng: -9.5},
			ServiceArea:   models.ServiceArea{Type: "radius", Center: models.GeoPoint{Lat: 49.0, Lng: -9.5}, RadiusKm: 200},
		},
	}
	resBorder := MatchOrganizations(models.GeoPoint{Lat: 49.0, Lng: -9.6}, borderOrgs)
	if resBorder.DataRegion != "eur" || len(resBorder.MatchedOrgIDs) != 1 || resBorder.MatchedOrgIDs[0] != "org-eur-border" {
		t.Fatalf("cross-region tie-break failed: %+v", resBorder)
	}
}
