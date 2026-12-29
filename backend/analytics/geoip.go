// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package analytics

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/oschwald/maxminddb-golang"
)

// GeoIPResolver resolves an IP address in memory to coarse location/ISP buckets.
type GeoIPResolver interface {
	Lookup(ip net.IP) GeoInfo
}

type cityRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"subdivisions"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
}

type asnRecord struct {
	AutonomousSystemNumber       uint   `maxminddb:"autonomous_system_number"`
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
}

// MaxMindResolver wraps optional offline GeoLite2 City and ASN MMDB files.
// Lookups run completely offline in memory without saving or logging raw IPs.
type MaxMindResolver struct {
	cityDB *maxminddb.Reader
	asnDB  *maxminddb.Reader
}

// NewMaxMindResolver opens any configured City/ASN .mmdb paths.
// Returns (nil, nil) when neither path is configured.
func NewMaxMindResolver(cityPath, asnPath string) (*MaxMindResolver, error) {
	cityPath = strings.TrimSpace(cityPath)
	asnPath = strings.TrimSpace(asnPath)
	if cityPath == "" && asnPath == "" {
		return nil, nil
	}
	res := &MaxMindResolver{}
	if cityPath != "" {
		db, err := maxminddb.Open(cityPath)
		if err != nil {
			return nil, fmt.Errorf("open GeoIP city DB %s: %w", cityPath, err)
		}
		res.cityDB = db
		slog.Info("Loaded offline GeoIP City database", "path", cityPath)
	}
	if asnPath != "" {
		db, err := maxminddb.Open(asnPath)
		if err != nil {
			_ = res.Close()
			return nil, fmt.Errorf("open GeoIP ASN database %s: %w", asnPath, err)
		}
		res.asnDB = db
		slog.Info("Loaded offline GeoIP ASN database", "path", asnPath)
	}
	return res, nil
}

// Close releases open MMDB readers.
func (m *MaxMindResolver) Close() error {
	if m == nil {
		return nil
	}
	var firstErr error
	if m.cityDB != nil {
		if err := m.cityDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if m.asnDB != nil {
		if err := m.asnDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Lookup resolves a parsed IP address into coarse Country, Region, City, and ISP labels.
func (m *MaxMindResolver) Lookup(ip net.IP) GeoInfo {
	var info GeoInfo
	if m == nil || ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() {
		return info
	}
	if m.cityDB != nil {
		var rec cityRecord
		if err := m.cityDB.Lookup(ip, &rec); err == nil {
			country := strings.ToUpper(strings.TrimSpace(rec.Country.ISOCode))
			var sub string
			if len(rec.Subdivisions) > 0 {
				sub = strings.ToUpper(strings.TrimSpace(rec.Subdivisions[0].ISOCode))
			}
			city := strings.TrimSpace(rec.City.Names["en"])
			info.Country = SanitizeCounterKey(country)
			if country != "" && sub != "" {
				info.Region = SanitizeCounterKey(country + "-" + sub)
			} else if country != "" {
				info.Region = SanitizeCounterKey(country)
			}
			if city != "" {
				switch {
				case sub != "" && country != "":
					info.City = SanitizeCounterKey(fmt.Sprintf("%s, %s (%s)", city, sub, country))
				case country != "":
					info.City = SanitizeCounterKey(fmt.Sprintf("%s (%s)", city, country))
				default:
					info.City = SanitizeCounterKey(city)
				}
			}
		}
	}
	if m.asnDB != nil {
		var rec asnRecord
		if err := m.asnDB.Lookup(ip, &rec); err == nil {
			org := strings.TrimSpace(rec.AutonomousSystemOrganization)
			if org != "" {
				info.ISP = SanitizeCounterKey(org)
			}
		}
	}
	return info
}

// LookupFromRequest resolves coarse geo/ISP metadata via the offline MMDB resolver
// when configured, falling back to reverse-proxy headers (Cloudflare / Cloud LB).
// The raw IP string is discarded immediately after the in-memory lookup.
func LookupFromRequest(r *http.Request, resolver GeoIPResolver, ipStr string) GeoInfo {
	var info GeoInfo
	if resolver != nil && ipStr != "" {
		if parsed := net.ParseIP(strings.TrimSpace(ipStr)); parsed != nil {
			info = resolver.Lookup(parsed)
		}
	}
	if r == nil {
		return info
	}
	if info.Country == "" {
		if c := strings.ToUpper(strings.TrimSpace(r.Header.Get("CF-IPCountry"))); len(c) == 2 && c != "XX" && c != "T1" {
			info.Country = SanitizeCounterKey(c)
		}
	}
	if info.Region == "" {
		if reg := strings.ToUpper(strings.TrimSpace(r.Header.Get("CF-Region-Code"))); reg != "" {
			if info.Country != "" {
				info.Region = SanitizeCounterKey(info.Country + "-" + reg)
			} else {
				info.Region = SanitizeCounterKey(reg)
			}
		}
	}
	if info.City == "" {
		if city := strings.TrimSpace(r.Header.Get("CF-IPCity")); city != "" {
			if info.Country != "" {
				info.City = SanitizeCounterKey(fmt.Sprintf("%s (%s)", city, info.Country))
			} else {
				info.City = SanitizeCounterKey(city)
			}
		}
	}
	// Google Cloud Load Balancer optional header: "COUNTRY,REGION,CITY"
	if gclb := strings.TrimSpace(r.Header.Get("X-Client-Geo-Location")); gclb != "" && (info.Country == "" || info.City == "") {
		parts := strings.Split(gclb, ",")
		if info.Country == "" && len(parts) >= 1 && len(strings.TrimSpace(parts[0])) == 2 {
			info.Country = SanitizeCounterKey(strings.ToUpper(strings.TrimSpace(parts[0])))
		}
		if info.Region == "" && len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			sub := strings.ToUpper(strings.TrimSpace(parts[1]))
			if info.Country != "" {
				info.Region = SanitizeCounterKey(info.Country + "-" + sub)
			} else {
				info.Region = SanitizeCounterKey(sub)
			}
		}
		if info.City == "" && len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
			city := strings.TrimSpace(parts[2])
			if info.Country != "" {
				info.City = SanitizeCounterKey(fmt.Sprintf("%s (%s)", city, info.Country))
			} else {
				info.City = SanitizeCounterKey(city)
			}
		}
	}
	return info
}
