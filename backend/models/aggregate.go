// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package models

// SwarmAggregateCell stores zero-PII daily integer counts for one coarse geohash-4 cell.
// OrgID, SwarmID, exact coordinates, descriptions, and contact fields are never stored here.
type SwarmAggregateCell struct {
	Day      string `firestore:"day" json:"day"`
	Geohash4 string `firestore:"geohash4" json:"geohash4"`
	Reported int    `firestore:"reported" json:"reported"`
	Captured int    `firestore:"captured" json:"captured"`
}

// HeatmapCell is the public k-anonymised rollup returned by GET /api/stats/heatmap.
type HeatmapCell struct {
	Geohash4 string  `json:"geohash4"`
	Lat      float64 `json:"lat"`
	Lng      float64 `json:"lng"`
	Reported int     `json:"reported"`
	Captured int     `json:"captured"`
	Total    int     `json:"total"`
}
