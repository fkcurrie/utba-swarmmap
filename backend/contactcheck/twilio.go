// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package contactcheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// PhoneLookupResult describes carrier/line metadata returned by an optional lookup API.
type PhoneLookupResult struct {
	Valid    bool
	LineType string // "mobile", "landline", "nonFixedVoip", "fixedVoip", "voip", etc.
}

// PhoneLookupClient checks whether a phone number is live and identifies VoIP burner lines.
type PhoneLookupClient interface {
	Lookup(ctx context.Context, e164 string) (PhoneLookupResult, error)
}

// SMSVerifier manages optional SMS one-time passcode verification via Twilio Verify.
type SMSVerifier interface {
	StartVerification(ctx context.Context, e164 string) error
	CheckVerification(ctx context.Context, e164, code string) (bool, error)
}

// TwilioLookupClient calls Twilio Lookup v2 (line_type_intelligence) when credentials are set.
type TwilioLookupClient struct {
	AccountSID string
	AuthToken  string
	BaseURL    string
	HTTPClient *http.Client
}

func (c *TwilioLookupClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Second}
}

func (c *TwilioLookupClient) Lookup(ctx context.Context, e164 string) (PhoneLookupResult, error) {
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = "https://lookups.twilio.com"
	}
	endpoint := base + "/v2/PhoneNumbers/" + url.PathEscape(e164) + "?Fields=line_type_intelligence"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return PhoneLookupResult{Valid: true}, err
	}
	req.SetBasicAuth(c.AccountSID, c.AuthToken)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return PhoneLookupResult{Valid: true}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return PhoneLookupResult{Valid: false}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PhoneLookupResult{Valid: true}, fmt.Errorf("twilio lookup HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Valid                bool `json:"valid"`
		LineTypeIntelligence struct {
			Type string `json:"type"`
		} `json:"line_type_intelligence"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&payload); err != nil {
		return PhoneLookupResult{Valid: true}, err
	}
	return PhoneLookupResult{
		Valid:    payload.Valid,
		LineType: strings.TrimSpace(payload.LineTypeIntelligence.Type),
	}, nil
}

// TwilioVerifyClient calls Twilio Verify v2 for optional adaptive SMS OTP verification.
type TwilioVerifyClient struct {
	AccountSID string
	AuthToken  string
	ServiceSID string
	BaseURL    string
	HTTPClient *http.Client
}

func (c *TwilioVerifyClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 6 * time.Second}
}

func (c *TwilioVerifyClient) baseURL() string {
	if base := strings.TrimRight(c.BaseURL, "/"); base != "" {
		return base
	}
	return "https://verify.twilio.com"
}

func (c *TwilioVerifyClient) StartVerification(ctx context.Context, e164 string) error {
	form := url.Values{
		"To":      {e164},
		"Channel": {"sms"},
	}
	endpoint := c.baseURL() + "/v2/Services/" + url.PathEscape(c.ServiceSID) + "/Verifications"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.AccountSID, c.AuthToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("twilio verify send HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *TwilioVerifyClient) CheckVerification(ctx context.Context, e164, code string) (bool, error) {
	form := url.Values{
		"To":   {e164},
		"Code": {strings.TrimSpace(code)},
	}
	endpoint := c.baseURL() + "/v2/Services/" + url.PathEscape(c.ServiceSID) + "/VerificationCheck"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false, err
	}
	req.SetBasicAuth(c.AccountSID, c.AuthToken)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest {
		return false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("twilio verify check HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&payload); err != nil {
		return false, err
	}
	return strings.EqualFold(payload.Status, "approved"), nil
}

// IsVoIPLineType returns true when Twilio Lookup reports a VoIP / virtual line.
func IsVoIPLineType(lineType string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(lineType)), "voip")
}
