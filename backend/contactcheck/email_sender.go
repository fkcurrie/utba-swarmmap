// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package contactcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// EmailSender dispatches optional reporter 1-click confirmation emails.
type EmailSender interface {
	SendVerificationEmail(ctx context.Context, toEmail, appName, verifyURL string) error
}

// ResendEmailSender sends transactional plain-text emails through Resend's REST API.
type ResendEmailSender struct {
	APIKey     string
	From       string
	BaseURL    string
	HTTPClient *http.Client
}

func (s *ResendEmailSender) httpClient() *http.Client {
	if s.HTTPClient != nil {
		return s.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Second}
}

func (s *ResendEmailSender) SendVerificationEmail(ctx context.Context, toEmail, appName, verifyURL string) error {
	base := strings.TrimRight(s.BaseURL, "/")
	if base == "" {
		base = "https://api.resend.com"
	}
	if strings.TrimSpace(appName) == "" {
		appName = "Bee Swarm Map"
	}
	bodyText := fmt.Sprintf(
		"Thanks for reporting a bee swarm on %s.\n\nConfirm your email address in one click so local volunteer collectors know they can reach you:\n%s\n\nIf you did not submit a report, you can safely ignore this message.\n",
		appName,
		verifyURL,
	)
	payload, err := json.Marshal(map[string]interface{}{
		"from":    s.From,
		"to":      []string{toEmail},
		"subject": fmt.Sprintf("Confirm your swarm report email (%s)", appName),
		"text":    bodyText,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/emails", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("resend email HTTP %d", resp.StatusCode)
	}
	return nil
}
