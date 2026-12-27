// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCloudflareTurnstileVerifier(t *testing.T) {
	t.Run("empty token fails without calling upstream", func(t *testing.T) {
		v := &CloudflareTurnstileVerifier{
			Secret: "sec",
			Client: &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				t.Fatal("upstream should not be called for empty token")
				return nil, nil
			})},
		}
		ok, err := v.Verify(context.Background(), "", "1.2.3.4")
		if err != nil || ok {
			t.Fatalf("expected (false, nil), got (%v, %v)", ok, err)
		}
	})

	t.Run("valid response returns true", func(t *testing.T) {
		v := &CloudflareTurnstileVerifier{
			Secret: "test-secret",
			Client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != defaultTurnstileVerifyURL {
					t.Errorf("unexpected URL: %s", r.URL.String())
				}
				if err := r.ParseForm(); err != nil {
					t.Errorf("parse form: %v", err)
				}
				if r.FormValue("secret") != "test-secret" || r.FormValue("response") != "good-tok" {
					t.Errorf("unexpected form values: %v", r.Form)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":true}`)),
					Header:     make(http.Header),
				}, nil
			})},
		}
		ok, err := v.Verify(context.Background(), "good-tok", "203.0.113.10")
		if err != nil || !ok {
			t.Fatalf("expected (true, nil), got (%v, %v)", ok, err)
		}
	})

	t.Run("rejected response returns false", func(t *testing.T) {
		v := &CloudflareTurnstileVerifier{
			Secret: "test-secret",
			Client: &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":false}`)),
					Header:     make(http.Header),
				}, nil
			})},
		}
		ok, err := v.Verify(context.Background(), "bad-tok", "")
		if err != nil || ok {
			t.Fatalf("expected (false, nil), got (%v, %v)", ok, err)
		}
	})
}
