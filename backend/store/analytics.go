// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package store

import (
	"context"
	"fmt"
	"hash/fnv"
	"sort"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/analytics"
	"google.golang.org/api/iterator"
)

const (
	analyticsCollection = "analytics_daily"
	analyticsShardCount = 10
	analyticsTTLDays    = 400
	analyticsTopLimit   = 15
)

func analyticsShardID(day, eventKey string, nowNano int64) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(eventKey))
	_, _ = fmt.Fprintf(h, "%d", nowNano%1000)
	shard := h.Sum32() % analyticsShardCount
	return fmt.Sprintf("%s_shard_%d", day, shard)
}

// RecordAnalyticsEvent increments anonymous sharded daily counters with a 400-day TTL.
// Never stores raw IP addresses or user identifiers.
func (s *Store) RecordAnalyticsEvent(ctx context.Context, evt analytics.EventRecord) error {
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	docRef := s.FirestoreClient.Collection(analyticsCollection).Doc(analyticsShardID(today, evt.Key, now.UnixNano()))

	payload := map[string]interface{}{
		"day":       today,
		"timestamp": now,
		"expireAt":  now.AddDate(0, 0, analyticsTTLDays),
	}
	switch evt.Type {
	case analytics.EventTypePageView:
		payload["pageViews"] = firestore.Increment(1)
		payload["pages"] = map[string]interface{}{evt.Key: firestore.Increment(1)}
		if evt.Referrer != "" {
			payload["referrers"] = map[string]interface{}{evt.Referrer: firestore.Increment(1)}
		}
	case analytics.EventTypeClick:
		payload["clicks"] = firestore.Increment(1)
		payload["actions"] = map[string]interface{}{evt.Key: firestore.Increment(1)}
	default:
		return nil
	}
	if evt.Geo.Country != "" {
		payload["countries"] = map[string]interface{}{evt.Geo.Country: firestore.Increment(1)}
	}
	if evt.Geo.Region != "" {
		payload["regions"] = map[string]interface{}{evt.Geo.Region: firestore.Increment(1)}
	}
	if evt.Geo.City != "" {
		payload["cities"] = map[string]interface{}{evt.Geo.City: firestore.Increment(1)}
	}
	if evt.Geo.ISP != "" {
		payload["isps"] = map[string]interface{}{evt.Geo.ISP: firestore.Increment(1)}
	}
	_, err := docRef.Set(ctx, payload, firestore.MergeAll)
	return err
}

func asInt64(v interface{}) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	default:
		return 0
	}
}

func addMapCounts(dst map[string]int64, raw interface{}) {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return
	}
	for k, v := range m {
		if c := asInt64(v); c > 0 {
			dst[k] += c
		}
	}
}

func topCounts(m map[string]int64, limit int) []analytics.NamedCount {
	out := make([]analytics.NamedCount, 0, len(m))
	for k, v := range m {
		if v > 0 {
			out = append(out, analytics.NamedCount{Label: k, Count: v})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Label < out[j].Label
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// GetAnalyticsSummary aggregates sharded daily anonymous counters for the last n days.
func (s *Store) GetAnalyticsSummary(ctx context.Context, days int) (analytics.Summary, error) {
	summary := analytics.Summary{
		DailyPageViews: make(map[string]int64),
		Pages:          []analytics.NamedCount{},
		Clicks:         []analytics.NamedCount{},
		Referrers:      []analytics.NamedCount{},
		Countries:      []analytics.NamedCount{},
		Regions:        []analytics.NamedCount{},
		Cities:         []analytics.NamedCount{},
		ISPs:           []analytics.NamedCount{},
	}
	now := time.Now().UTC()
	startDate := now.AddDate(0, 0, -days)

	pages := make(map[string]int64)
	actions := make(map[string]int64)
	referrers := make(map[string]int64)
	countries := make(map[string]int64)
	regions := make(map[string]int64)
	cities := make(map[string]int64)
	isps := make(map[string]int64)

	iter := s.FirestoreClient.Collection(analyticsCollection).Where("timestamp", ">=", startDate).Documents(ctx)
	defer iter.Stop()
	for {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return summary, fmt.Errorf("iterate analytics_daily: %w", err)
		}
		data := doc.Data()
		day, _ := data["day"].(string)
		if day == "" {
			if ts, ok := data["timestamp"].(time.Time); ok {
				day = ts.UTC().Format("2006-01-02")
			}
		}
		pv := asInt64(data["pageViews"])
		ck := asInt64(data["clicks"])
		summary.TotalPageViews += pv
		summary.TotalClicks += ck
		if day != "" {
			summary.DailyPageViews[day] += pv
		}
		addMapCounts(pages, data["pages"])
		addMapCounts(actions, data["actions"])
		addMapCounts(referrers, data["referrers"])
		addMapCounts(countries, data["countries"])
		addMapCounts(regions, data["regions"])
		addMapCounts(cities, data["cities"])
		addMapCounts(isps, data["isps"])
	}

	for i := 0; i < days; i++ {
		d := now.AddDate(0, 0, -i).Format("2006-01-02")
		if _, ok := summary.DailyPageViews[d]; !ok {
			summary.DailyPageViews[d] = 0
		}
	}
	summary.Pages = topCounts(pages, analyticsTopLimit)
	summary.Clicks = topCounts(actions, analyticsTopLimit)
	summary.Referrers = topCounts(referrers, analyticsTopLimit)
	summary.Countries = topCounts(countries, analyticsTopLimit)
	summary.Regions = topCounts(regions, analyticsTopLimit)
	summary.Cities = topCounts(cities, analyticsTopLimit)
	summary.ISPs = topCounts(isps, analyticsTopLimit)
	return summary, nil
}
