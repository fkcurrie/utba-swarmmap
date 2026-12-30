// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package contactcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"strings"
	"time"

	"github.com/nyaruka/phonenumbers"
)

// MXResolver abstracts DNS lookups so unit tests stay deterministic and offline.
type MXResolver interface {
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

var disposableDomains = map[string]bool{
	"mailinator.com":     true,
	"guerrillamail.com":  true,
	"guerrillamail.net":  true,
	"guerrillamail.org":  true,
	"sharklasers.com":    true,
	"10minutemail.com":   true,
	"10minutemail.net":   true,
	"tempmail.com":       true,
	"temp-mail.org":      true,
	"temp-mail.io":       true,
	"yopmail.com":        true,
	"yopmail.fr":         true,
	"throwawaymail.com":  true,
	"trashmail.com":      true,
	"trashmail.net":      true,
	"getnada.com":        true,
	"nada.email":         true,
	"maildrop.cc":        true,
	"dispostable.com":    true,
	"fakeinbox.com":      true,
	"mintemail.com":      true,
	"mailnesia.com":      true,
	"mohmal.com":         true,
	"emailondeck.com":    true,
	"burnermail.io":      true,
	"spamgourmet.com":    true,
	"mytemp.email":       true,
	"tempail.com":        true,
	"minuteinbox.com":    true,
	"mailcatch.com":      true,
	"inboxkitten.com":    true,
	"harakirimail.com":   true,
	"jetable.org":        true,
	"moakt.com":          true,
	"tmpmail.org":        true,
	"tmpmail.net":        true,
	"crazymailing.com":   true,
	"mailinator.net":     true,
	"mailinator2.com":    true,
	"spam4.me":           true,
	"grr.la":             true,
	"pokemail.net":       true,
	"tempr.email":        true,
	"discard.email":      true,
	"wegwerfmail.de":     true,
	"anonymbox.com":      true,
	"mailtemp.info":      true,
	"internxt.com":       false, // explicit false: real privacy provider
	"proton.me":          false,
	"protonmail.com":     false,
	"duck.com":           false,
	"relay.firefox.com":  false,
	"privaterelay.apple": false,
	"icloud.com":         false,
	"fastmail.com":       false,
	"tuta.com":           false,
	"tutanota.com":       false,
}

func digitsOnly(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isAllSameDigit(digits string) bool {
	if len(digits) < 2 {
		return false
	}
	first := digits[0]
	for i := 1; i < len(digits); i++ {
		if digits[i] != first {
			return false
		}
	}
	return true
}

func isTrivialSequence(digits string) bool {
	if len(digits) < 7 {
		return false
	}
	asc, desc := true, true
	for i := 1; i < len(digits); i++ {
		d := int(digits[i]) - int(digits[i-1])
		if d != 1 && !(digits[i-1] == '9' && digits[i] == '0') {
			asc = false
		}
		if d != -1 && !(digits[i-1] == '0' && digits[i] == '9') {
			desc = false
		}
	}
	return asc || desc
}

// isReservedNANPFictional checks FCC-reserved 555-0100..555-0199 fictional numbers.
func isReservedNANPFictional(num *phonenumbers.PhoneNumber) bool {
	if num.GetCountryCode() != 1 {
		return false
	}
	nsn := phonenumbers.GetNationalSignificantNumber(num)
	if len(nsn) != 10 {
		return false
	}
	exchange := nsn[3:6]
	line := nsn[6:10]
	return exchange == "555" && strings.HasPrefix(line, "01")
}

// ValidatePhone validates a phone number offline using libphonenumber and rejects
// obvious prank/fictional patterns (repeating digits, sequences, NANP 555-01xx).
// Returns the normalised E.164 string on success.
func ValidatePhone(raw, defaultRegion string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("Please enter a phone number so a volunteer collector can confirm before travelling.")
	}
	region := strings.ToUpper(strings.TrimSpace(defaultRegion))
	if len(region) != 2 {
		region = "CA"
	}
	num, err := phonenumbers.Parse(trimmed, region)
	if err != nil {
		return "", errors.New("That phone number does not look valid. Include your area code (or country code, e.g. +44).")
	}
	if !phonenumbers.IsValidNumber(num) {
		return "", errors.New("That phone number does not match a valid numbering plan. Please double-check and include your area or country code.")
	}
	nsn := phonenumbers.GetNationalSignificantNumber(num)
	if isAllSameDigit(nsn) || isTrivialSequence(digitsOnly(nsn)) || isReservedNANPFictional(num) {
		return "", errors.New("Please provide a real reachable phone number so a volunteer collector can confirm before travelling.")
	}
	return phonenumbers.Format(num, phonenumbers.E164), nil
}

func isDisposableDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	for d != "" {
		if blocked, exists := disposableDomains[d]; exists {
			return blocked
		}
		idx := strings.IndexByte(d, '.')
		if idx < 0 {
			break
		}
		d = d[idx+1:]
	}
	return false
}

// ValidateEmail checks optional reporter email addresses for valid syntax,
// known disposable/throwaway domains, and DNS MX reachability.
// DNS timeouts/temporary network errors fail open so genuine callers are never blocked.
func ValidateEmail(ctx context.Context, raw string, resolver MXResolver) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil // email is optional
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return errors.New("Please enter a valid email address or leave the email field blank.")
	}
	parsed, err := mail.ParseAddress(trimmed)
	if err != nil || parsed.Address != trimmed {
		return errors.New("Please enter a valid email address or leave the email field blank.")
	}
	at := strings.LastIndexByte(trimmed, '@')
	if at <= 0 || at >= len(trimmed)-1 {
		return errors.New("Please enter a valid email address or leave the email field blank.")
	}
	domain := strings.ToLower(strings.TrimSpace(trimmed[at+1:]))
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return errors.New("Please check the domain part of your email address (for example, @gmail.com).")
	}
	if isDisposableDomain(domain) {
		return errors.New("Disposable email addresses are not accepted. Please use a regular email address or leave it blank.")
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	mxs, mxErr := resolver.LookupMX(lookupCtx, domain)
	if mxErr == nil && len(mxs) > 0 {
		return nil
	}
	var dnsErr *net.DNSError
	if errors.As(mxErr, &dnsErr) && dnsErr.IsNotFound {
		return fmt.Errorf("The email domain %q does not appear to accept email. Please check for typos.", domain)
	}
	// Fallback to A/AAAA check if no MX record was returned; fail open on timeouts/network errors.
	if mxErr == nil && len(mxs) == 0 {
		hosts, hErr := resolver.LookupHost(lookupCtx, domain)
		if hErr == nil && len(hosts) > 0 {
			return nil
		}
		if errors.As(hErr, &dnsErr) && dnsErr.IsNotFound {
			return fmt.Errorf("The email domain %q does not appear to accept email. Please check for typos.", domain)
		}
	}
	return nil
}
