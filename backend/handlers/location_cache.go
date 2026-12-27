// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const geohashBase32 = "0123456789bcdefghjkmnpqrstuvwxyz"

// EncodeGeohash returns a base32 geohash of the requested character precision.
func EncodeGeohash(lat, lon float64, precision int) string {
	if precision <= 0 {
		precision = 7
	}
	latMin, latMax := -90.0, 90.0
	lonMin, lonMax := -180.0, 180.0
	var out []byte
	var ch, bit int
	even := true

	for len(out) < precision {
		if even {
			mid := (lonMin + lonMax) / 2
			if lon >= mid {
				ch |= 1 << (4 - bit)
				lonMin = mid
			} else {
				lonMax = mid
			}
		} else {
			mid := (latMin + latMax) / 2
			if lat >= mid {
				ch |= 1 << (4 - bit)
				latMin = mid
			} else {
				latMax = mid
			}
		}
		even = !even
		bit++
		if bit == 5 {
			out = append(out, geohashBase32[ch])
			bit = 0
			ch = 0
		}
	}
	return string(out)
}

type geoCacheEntry struct {
	value     string
	expiresAt time.Time
}

// CachedLocationService caches reverse-geocoding results by rounded geohash cell.
type CachedLocationService struct {
	Inner      LocationService
	Precision  int
	TTL        time.Duration
	MaxEntries int

	mu      sync.Mutex
	entries map[string]geoCacheEntry
}

func (c *CachedLocationService) GetNearestIntersection(ctx context.Context, lat, lon float64) (string, error) {
	precision := c.Precision
	if precision <= 0 {
		precision = 7
	}
	ttl := c.TTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	maxEntries := c.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 1000
	}

	key := EncodeGeohash(lat, lon, precision)
	now := time.Now()

	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]geoCacheEntry)
	}
	if entry, ok := c.entries[key]; ok && now.Before(entry.expiresAt) {
		c.mu.Unlock()
		return entry.value, nil
	}
	c.mu.Unlock()

	val, err := c.Inner.GetNearestIntersection(ctx, lat, lon)
	if err != nil {
		return "", err
	}

	c.mu.Lock()
	if len(c.entries) >= maxEntries {
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxEntries {
			clear(c.entries)
		}
	}
	c.entries[key] = geoCacheEntry{
		value:     val,
		expiresAt: now.Add(ttl),
	}
	c.mu.Unlock()
	return val, nil
}

// GeoapifyLocationService implements LocationService using Geoapify free-tier reverse geocoding.
type GeoapifyLocationService struct {
	Client  *http.Client
	APIKey  string
	BaseURL string
}

func (s *GeoapifyLocationService) GetNearestIntersection(ctx context.Context, lat, lon float64) (string, error) {
	if s.APIKey == "" {
		return "", fmt.Errorf("geoapify api key is required")
	}
	baseURL := s.BaseURL
	if baseURL == "" {
		baseURL = "https://api.geoapify.com"
	}
	endpoint := fmt.Sprintf("%s/v1/geocode/reverse?lat=%f&lon=%f&format=json&apiKey=%s", baseURL, lat, lon, s.APIKey)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("geoapify returned status %d", resp.StatusCode)
	}

	var result struct {
		Results []struct {
			Formatted string `json:"formatted"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", err
	}
	if len(result.Results) > 0 && result.Results[0].Formatted != "" {
		return result.Results[0].Formatted, nil
	}
	return "Unknown location", nil
}
