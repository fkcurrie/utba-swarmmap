// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package orgs

import (
	"math"

	"github.com/fkcurrie/utba-swarmmap/models"
)

const earthRadiusKm = 6371.0

// RoutingResult describes the winning region and matched organisations for a coordinate.
type RoutingResult struct {
	DataRegion    string   `json:"dataRegion,omitempty"`
	MatchedOrgIDs []string `json:"matchedOrgIDs"`
	Uncovered     bool     `json:"uncovered"`
	Message       string   `json:"message,omitempty"`
}

// DistanceKm computes great-circle Haversine distance between two WGS-84 points.
func DistanceKm(a, b models.GeoPoint) float64 {
	dLat := (b.Lat - a.Lat) * math.Pi / 180.0
	dLng := (b.Lng - a.Lng) * math.Pi / 180.0
	lat1 := a.Lat * math.Pi / 180.0
	lat2 := b.Lat * math.Pi / 180.0

	h := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(lat1)*math.Cos(lat2)*math.Sin(dLng/2)*math.Sin(dLng/2)
	return 2 * earthRadiusKm * math.Atan2(math.Sqrt(h), math.Sqrt(1-h))
}

// PointInPolygon checks whether pt lies inside ring using ray casting.
func PointInPolygon(pt models.GeoPoint, ring []models.GeoPoint) bool {
	if len(ring) < 3 {
		return false
	}
	inside := false
	j := len(ring) - 1
	for i := 0; i < len(ring); i++ {
		yi, yj := ring[i].Lat, ring[j].Lat
		xi, xj := ring[i].Lng, ring[j].Lng
		intersects := ((yi > pt.Lat) != (yj > pt.Lat)) &&
			(pt.Lng < (xj-xi)*(pt.Lat-yi)/(yj-yi)+xi)
		if intersects {
			inside = !inside
		}
		j = i
	}
	return inside
}

func matchesArea(pt models.GeoPoint, area models.ServiceArea) bool {
	switch area.Type {
	case "radius":
		return area.RadiusKm > 0 && DistanceKm(pt, area.Center) <= area.RadiusKm
	case "polygon":
		return PointInPolygon(pt, area.Polygon)
	default:
		return false
	}
}

// MatchOrganizations selects all verified organisations covering pt, tie-breaking
// cross-region overlaps strictly to the nearest organisation centroid's dataRegion.
func MatchOrganizations(pt models.GeoPoint, candidates []models.Organization) RoutingResult {
	type match struct {
		org  models.Organization
		dist float64
	}

	var matched []match
	for _, org := range candidates {
		if org.Status != "verified" || org.DataRegion == "" {
			continue
		}
		if matchesArea(pt, org.ServiceArea) {
			matched = append(matched, match{
				org:  org,
				dist: DistanceKm(pt, org.DefaultCenter),
			})
		}
	}

	if len(matched) == 0 {
		return RoutingResult{
			MatchedOrgIDs: []string{},
			Uncovered:     true,
			Message:       "No local beekeeping organisation covers this area yet — consider starting one.",
		}
	}

	// Pick the region of the nearest matching org centroid so PII is never duplicated across regions.
	best := matched[0]
	for _, m := range matched[1:] {
		if m.dist < best.dist {
			best = m
		}
	}

	ids := make([]string, 0, len(matched))
	for _, m := range matched {
		if m.org.DataRegion == best.org.DataRegion {
			ids = append(ids, m.org.ID)
		}
	}

	return RoutingResult{
		DataRegion:    best.org.DataRegion,
		MatchedOrgIDs: ids,
		Uncovered:     false,
	}
}
