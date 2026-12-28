// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package orgs

import (
	"math"
	"testing"
)

func TestEncodeAndDecodeGeohash4(t *testing.T) {
	// Toronto City Hall
	hash := EncodeGeohash(43.6532, -79.3832, 4)
	if len(hash) != 4 {
		t.Fatalf("expected precision-4 geohash, got %q", hash)
	}
	lat, lng, ok := DecodeGeohashCenter(hash)
	if !ok {
		t.Fatalf("failed to decode geohash %q", hash)
	}
	if math.Abs(lat-43.6532) > 0.2 || math.Abs(lng-(-79.3832)) > 0.4 {
		t.Fatalf("decoded centre (%f, %f) too far from Toronto", lat, lng)
	}
	if _, _, ok := DecodeGeohashCenter("!"); ok {
		t.Fatal("expected invalid geohash to return ok=false")
	}
}
