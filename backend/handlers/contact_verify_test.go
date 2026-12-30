// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fkcurrie/utba-swarmmap/contactcheck"
	"github.com/google/uuid"
)

type stubMX struct {
	mxs []*net.MX
	err error
}

func (s stubMX) LookupMX(_ context.Context, _ string) ([]*net.MX, error) { return s.mxs, s.err }
func (s stubMX) LookupHost(_ context.Context, _ string) ([]string, error) {
	return nil, s.err
}

type stubPhoneLookup struct {
	res contactcheck.PhoneLookupResult
	err error
}

func (s stubPhoneLookup) Lookup(_ context.Context, _ string) (contactcheck.PhoneLookupResult, error) {
	return s.res, s.err
}

type stubSMSVerifier struct {
	startErr error
	checkOK  bool
	checkErr error
}

func (s stubSMSVerifier) StartVerification(_ context.Context, _ string) error { return s.startErr }
func (s stubSMSVerifier) CheckVerification(_ context.Context, _, _ string) (bool, error) {
	return s.checkOK, s.checkErr
}

type stubEmailSender struct {
	sentTo  string
	sentURL string
}

func (s *stubEmailSender) SendVerificationEmail(_ context.Context, to, _, verifyURL string) error {
	s.sentTo = to
	s.sentURL = verifyURL
	return nil
}

func newConfirmReq(fields map[string]string) *http.Request {
	form := url.Values{
		"referenceID":   {uuid.NewString()},
		"description":   {"Large cluster on apple tree"},
		"latitude":      {"43.6532"},
		"longitude":     {"-79.3832"},
		"intersection":  {"Queen & Spadina"},
		"reporterPhone": {"416-555-2199"},
	}
	for k, v := range fields {
		form.Set(k, v)
	}
	req := httptest.NewRequest(http.MethodPost, "/confirm_swarm", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func TestConfirmSwarmContactValidation(t *testing.T) {
	okMX := stubMX{mxs: []*net.MX{{Host: "mx.gmail.com.", Pref: 10}}}

	t.Run("rejects fictional 555-01xx and repeating digits", func(t *testing.T) {
		for _, phone := range []string{"416-555-0199", "111-111-1111", "1234567890"} {
			h := &Handlers{Store: &MockStore{}, EmailMXResolver: okMX}
			rr := httptest.NewRecorder()
			h.ConfirmSwarmHandler(rr, newConfirmReq(map[string]string{"reporterPhone": phone}))
			if rr.Code != http.StatusBadRequest {
				t.Errorf("phone %q: expected 400, got %d: %s", phone, rr.Code, rr.Body.String())
			}
		}
	})

	t.Run("rejects disposable email and NXDOMAIN", func(t *testing.T) {
		hDisp := &Handlers{Store: &MockStore{}, EmailMXResolver: okMX}
		rr := httptest.NewRecorder()
		hDisp.ConfirmSwarmHandler(rr, newConfirmReq(map[string]string{"reporterEmail": "prank@mailinator.com"}))
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected disposable email rejected 400, got %d", rr.Code)
		}

		hNX := &Handlers{Store: &MockStore{}, EmailMXResolver: stubMX{err: &net.DNSError{Err: "no such host", IsNotFound: true}}}
		rrNX := httptest.NewRecorder()
		hNX.ConfirmSwarmHandler(rrNX, newConfirmReq(map[string]string{"reporterEmail": "typo@no-such-domain.invalid"}))
		if rrNX.Code != http.StatusBadRequest {
			t.Fatalf("expected NXDOMAIN rejected 400, got %d", rrNX.Code)
		}
	})

	t.Run("twilio lookup rejects dead number and flags voip", func(t *testing.T) {
		hDead := &Handlers{Store: &MockStore{}, EmailMXResolver: okMX, PhoneLookup: stubPhoneLookup{res: contactcheck.PhoneLookupResult{Valid: false}}}
		rrDead := httptest.NewRecorder()
		hDead.ConfirmSwarmHandler(rrDead, newConfirmReq(nil))
		if rrDead.Code != http.StatusBadRequest {
			t.Fatalf("expected dead number rejected 400, got %d", rrDead.Code)
		}
	})

	t.Run("adaptive SMS returns 428 then succeeds with signed cookie", func(t *testing.T) {
		mem := newE2EMemoryStore()
		h := &Handlers{
			Store:           mem,
			EmailMXResolver: okMX,
			PhoneLookup:     stubPhoneLookup{res: contactcheck.PhoneLookupResult{Valid: true, LineType: "nonFixedVoip"}},
			SMSVerifier:     stubSMSVerifier{checkOK: true},
		}
		rr428 := httptest.NewRecorder()
		h.ConfirmSwarmHandler(rr428, newConfirmReq(nil))
		if rr428.Code != http.StatusPreconditionRequired {
			t.Fatalf("expected 428 for unverified VoIP/no-media report, got %d: %s", rr428.Code, rr428.Body.String())
		}
		var gate map[string]any
		_ = json.NewDecoder(rr428.Body).Decode(&gate)
		if gate["requiresSmsVerification"] != true {
			t.Fatalf("expected requiresSmsVerification=true, got %+v", gate)
		}

		// Verify OTP via /api/verify/sms/check to obtain signed HttpOnly cookie.
		chkReq := httptest.NewRequest(http.MethodPost, "/api/verify/sms/check", bytes.NewBufferString(`{"phone":"416-555-2199","code":"123456"}`))
		chkRR := httptest.NewRecorder()
		h.CheckSMSVerifyHandler(chkRR, chkReq)
		if chkRR.Code != http.StatusOK || len(chkRR.Result().Cookies()) == 0 {
			t.Fatalf("expected 200 and signed cookie, got %d cookies=%d", chkRR.Code, len(chkRR.Result().Cookies()))
		}
		smsCookie := chkRR.Result().Cookies()[0]

		refOK := uuid.NewString()
		okReq := newConfirmReq(map[string]string{"referenceID": refOK})
		okReq.AddCookie(smsCookie)
		okRR := httptest.NewRecorder()
		h.ConfirmSwarmHandler(okRR, okReq)
		if okRR.Code != http.StatusOK {
			t.Fatalf("expected 200 after SMS verification, got %d: %s", okRR.Code, okRR.Body.String())
		}
		saved, _ := mem.GetSwarmByID(context.Background(), refOK)
		if saved == nil || !saved.PhoneVerified || saved.PhoneLineType != "nonFixedVoip" {
			t.Fatalf("expected PhoneVerified=true and PhoneLineType=nonFixedVoip, got %+v", saved)
		}
	})

	t.Run("sends 1-click email verification and confirms token", func(t *testing.T) {
		tmpl, err := template.ParseGlob("../templates/*.html")
		if err != nil {
			t.Fatalf("parse templates: %v", err)
		}
		mem := newE2EMemoryStore()
		sender := &stubEmailSender{}
		h := &Handlers{
			Store:           mem,
			Templates:       tmpl,
			EmailMXResolver: okMX,
			EmailSender:     sender,
		}
		refEmail := uuid.NewString()
		rr := httptest.NewRecorder()
		h.ConfirmSwarmHandler(rr, newConfirmReq(map[string]string{
			"referenceID":   refEmail,
			"reporterEmail": "caller@gmail.com",
		}))
		if rr.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
		}
		if sender.sentTo != "caller@gmail.com" || !strings.Contains(sender.sentURL, "/swarm/verify-email?token=") {
			t.Fatalf("expected verification email sent, got %+v", sender)
		}
		u, _ := url.Parse(sender.sentURL)
		tok := u.Query().Get("token")
		vRR := httptest.NewRecorder()
		h.VerifySwarmEmailHandler(vRR, httptest.NewRequest(http.MethodGet, "/swarm/verify-email?token="+url.QueryEscape(tok), nil))
		if vRR.Code != http.StatusOK || !strings.Contains(vRR.Body.String(), "Email Confirmed") {
			t.Fatalf("expected 200 Email Confirmed, got %d", vRR.Code)
		}
		saved, _ := mem.GetSwarmByID(context.Background(), refEmail)
		if saved == nil || !saved.ReporterEmailVerified || saved.EmailVerifyToken != "" {
			t.Fatalf("expected verified email and cleared token, got %+v", saved)
		}
	})
}
