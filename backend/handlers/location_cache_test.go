// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type countingLocationService struct {
	calls int
}

func (c *countingLocationService) GetNearestIntersection(_ context.Context, _, _ float64) (string, error) {
	c.calls++
	return fmt.Sprintf("Result #%d", c.calls), nil
}

func TestCachedLocationService_GeohashCacheHit(t *testing.T) {
	inner := &countingLocationService{}
	cached := &CachedLocationService{
		Inner:     inner,
		Precision: 7,
		TTL:       time.Minute,
	}

	got1, err := cached.GetNearestIntersection(context.Background(), 43.65320, -79.38320)
	if err != nil {
		t.Fatal(err)
	}
	// Nearby coordinate inside the same precision-7 geohash cell should hit cache.
	got2, err := cached.GetNearestIntersection(context.Background(), 43.65321, -79.38321)
	if err != nil {
		t.Fatal(err)
	}
	if got1 != got2 || inner.calls != 1 {
		t.Errorf("expected cache hit (1 call), got calls=%d got1=%q got2=%q", inner.calls, got1, got2)
	}
}

func TestGeoapifyLocationService(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"results":[{"formatted":"10 Downing Street, London"}]}`)
	}))
	defer srv.Close()

	svc := &GeoapifyLocationService{
		Client:  srv.Client(),
		APIKey:  "test-key",
		BaseURL: srv.URL,
	}
	got, err := svc.GetNearestIntersection(context.Background(), 51.5034, -0.1276)
	if err != nil {
		t.Fatal(err)
	}
	if got != "10 Downing Street, London" {
		t.Errorf("unexpected result: %q", got)
	}
}
