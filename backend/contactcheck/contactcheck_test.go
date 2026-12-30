// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package contactcheck

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type stubMXResolver struct {
	mxs     []*net.MX
	mxErr   error
	hosts   []string
	hostErr error
}

func (s stubMXResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return s.mxs, s.mxErr
}

func (s stubMXResolver) LookupHost(_ context.Context, _ string) ([]string, error) {
	return s.hosts, s.hostErr
}

func TestValidatePhone(t *testing.T) {
	valid := []struct {
		raw    string
		region string
		want   string
	}{
		{"(416) 234-5678", "CA", "+14162345678"},
		{"+44 20 7946 0958", "GB", "+442079460958"},
		{"+61 2 9374 4000", "AU", "+61293744000"},
		{"416-555-2191", "CA", "+14165552191"},
	}
	for _, tc := range valid {
		got, err := ValidatePhone(tc.raw, tc.region)
		if err != nil || got != tc.want {
			t.Errorf("ValidatePhone(%q, %q) = (%q, %v), want (%q, nil)", tc.raw, tc.region, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"123",
		"abc-def-ghij",
		"416-555-0199",
		"+1 416 555 0101",
		"111-111-1111",
		"0000000000",
		"123-456-7890",
		"098-765-4321",
	}
	for _, raw := range invalid {
		if got, err := ValidatePhone(raw, "CA"); err == nil {
			t.Errorf("ValidatePhone(%q) unexpectedly succeeded with %q", raw, got)
		}
	}
}

func TestValidateEmail(t *testing.T) {
	ctx := context.Background()
	okMX := stubMXResolver{mxs: []*net.MX{{Host: "mx.example.com.", Pref: 10}}}

	if err := ValidateEmail(ctx, "", okMX); err != nil {
		t.Fatalf("empty email should be allowed: %v", err)
	}
	if err := ValidateEmail(ctx, "caller@gmail.com", okMX); err != nil {
		t.Fatalf("valid email rejected: %v", err)
	}
	for _, bad := range []string{"not-an-email", "Name <a@b.com>", "a@localhost", "prank@mailinator.com", "x@sub.yopmail.com"} {
		if err := ValidateEmail(ctx, bad, okMX); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}

	nxdomain := stubMXResolver{mxErr: &net.DNSError{Err: "no such host", IsNotFound: true}}
	if err := ValidateEmail(ctx, "typo@gmial-nonexistent-xyz.example", nxdomain); err == nil {
		t.Errorf("expected NXDOMAIN email to be rejected")
	}

	timeoutErr := stubMXResolver{mxErr: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
	if err := ValidateEmail(ctx, "real@example.com", timeoutErr); err != nil {
		t.Errorf("expected transient DNS timeout to fail open, got %v", err)
	}
}

func TestTwilioLookupAndVerify(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/v2/PhoneNumbers/"):
			if strings.Contains(r.URL.Path, "0000") {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid":                  true,
				"line_type_intelligence": map[string]string{"type": "nonFixedVoip"},
			})
		case strings.HasSuffix(r.URL.Path, "/Verifications"):
			w.WriteHeader(http.StatusCreated)
		case strings.HasSuffix(r.URL.Path, "/VerificationCheck"):
			_ = r.ParseForm()
			status := "pending"
			if r.FormValue("Code") == "123456" {
				status = "approved"
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
		}
	}))
	defer ts.Close()

	lc := &TwilioLookupClient{AccountSID: "AC123", AuthToken: "tok", BaseURL: ts.URL}
	res, err := lc.Lookup(context.Background(), "+14162345678")
	if err != nil || !res.Valid || !IsVoIPLineType(res.LineType) {
		t.Fatalf("unexpected lookup result: %+v err=%v", res, err)
	}
	invalidRes, err := lc.Lookup(context.Background(), "+14165550000")
	if err != nil || invalidRes.Valid {
		t.Fatalf("expected 404 lookup to return invalid, got %+v err=%v", invalidRes, err)
	}

	vc := &TwilioVerifyClient{AccountSID: "AC123", AuthToken: "tok", ServiceSID: "VA123", BaseURL: ts.URL}
	if err := vc.StartVerification(context.Background(), "+14162345678"); err != nil {
		t.Fatalf("StartVerification failed: %v", err)
	}
	if ok, err := vc.CheckVerification(context.Background(), "+14162345678", "000000"); err != nil || ok {
		t.Fatalf("expected wrong OTP rejected, got ok=%v err=%v", ok, err)
	}
	if ok, err := vc.CheckVerification(context.Background(), "+14162345678", "123456"); err != nil || !ok {
		t.Fatalf("expected right OTP approved, got ok=%v err=%v", ok, err)
	}
}

func TestResendEmailSender(t *testing.T) {
	var authHeader, gotSubject string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader = r.Header.Get("Authorization")
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		gotSubject, _ = payload["subject"].(string)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	sender := &ResendEmailSender{APIKey: "re_test_123", From: "noreply@beeswarmmap.org", BaseURL: ts.URL}
	if err := sender.SendVerificationEmail(context.Background(), "caller@example.com", "Bee Swarm Map", "https://www.beeswarmmap.org/swarm/verify-email?token=abc"); err != nil {
		t.Fatalf("SendVerificationEmail failed: %v", err)
	}
	if authHeader != "Bearer re_test_123" || !strings.Contains(gotSubject, "Confirm your swarm report email") {
		t.Fatalf("unexpected Resend request auth=%q subject=%q", authHeader, gotSubject)
	}
}
