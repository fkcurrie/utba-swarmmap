// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package orgs

import "strings"

const base32Chars = "0123456789bcdefghjkmnpqrstuvwxyz"

// EncodeGeohash returns a lowercase base32 geohash string for (lat, lng) at the requested precision.
// Precision 4 covers roughly 39 km x 19 km, preventing individual address re-identification.
func EncodeGeohash(lat, lng float64, precision int) string {
	if precision <= 0 {
		precision = 4
	}
	if precision > 12 {
		precision = 12
	}
	latMin, latMax := -90.0, 90.0
	lngMin, lngMax := -180.0, 180.0
	isEven := true
	bit := 0
	ch := 0
	bits := []int{16, 8, 4, 2, 1}
	var out strings.Builder
	out.Grow(precision)

	for out.Len() < precision {
		if isEven {
			mid := (lngMin + lngMax) / 2
			if lng >= mid {
				ch |= bits[bit]
				lngMin = mid
			} else {
				lngMax = mid
			}
		} else {
			mid := (latMin + latMax) / 2
			if lat >= mid {
				ch |= bits[bit]
				latMin = mid
			} else {
				latMax = mid
			}
		}
		isEven = !isEven
		if bit < 4 {
			bit++
		} else {
			out.WriteByte(base32Chars[ch])
			bit = 0
			ch = 0
		}
	}
	return out.String()
}

// DecodeGeohashCenter returns the approximate centre (lat, lng) of a geohash cell.
func DecodeGeohashCenter(hash string) (float64, float64, bool) {
	h := strings.ToLower(strings.TrimSpace(hash))
	if h == "" {
		return 0, 0, false
	}
	latMin, latMax := -90.0, 90.0
	lngMin, lngMax := -180.0, 180.0
	isEven := true

	for i := 0; i < len(h); i++ {
		idx := strings.IndexByte(base32Chars, h[i])
		if idx < 0 {
			return 0, 0, false
		}
		for bit := 4; bit >= 0; bit-- {
			mask := 1 << bit
			if isEven {
				mid := (lngMin + lngMax) / 2
				if idx&mask != 0 {
					lngMin = mid
				} else {
					lngMax = mid
				}
			} else {
				mid := (latMin + latMax) / 2
				if idx&mask != 0 {
					latMin = mid
				} else {
					latMax = mid
				}
			}
			isEven = !isEven
		}
	}
	return (latMin + latMax) / 2, (lngMin + lngMax) / 2, true
}
