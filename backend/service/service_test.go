// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package service

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/models"
)

type stubStore struct {
	allSwarms     []models.SwarmReport
	sessionSwarms []models.SwarmReport
	err           error
}

func (s *stubStore) GetAllSwarms(context.Context) ([]models.SwarmReport, error) {
	return s.allSwarms, s.err
}
func (s *stubStore) GetSwarmsBySessionID(context.Context, string) ([]models.SwarmReport, error) {
	return s.sessionSwarms, s.err
}
func (s *stubStore) TrackVisit(context.Context, string) error                     { return nil }
func (s *stubStore) GetVisitCounts(context.Context, int) (map[string]int, error)  { return nil, nil }
func (s *stubStore) GetUserByEmail(context.Context, string) (*models.User, error) { return nil, nil }
func (s *stubStore) GetUserByVerificationToken(context.Context, string) (*models.User, error) {
	return nil, nil
}
func (s *stubStore) GetUserByResetToken(context.Context, string) (*models.User, error) {
	return nil, nil
}
func (s *stubStore) CreateUser(context.Context, models.User) (string, error)       { return "", nil }
func (s *stubStore) GetSession(context.Context, string) (*models.Session, error)   { return nil, nil }
func (s *stubStore) CreateSession(context.Context, models.Session) (string, error) { return "", nil }
func (s *stubStore) DeleteSession(context.Context, string) error                   { return nil }
func (s *stubStore) CreateSwarm(context.Context, models.SwarmReport) error         { return nil }
func (s *stubStore) UpdateUser(context.Context, string, []firestore.Update) error  { return nil }
func (s *stubStore) UpdateUserFields(context.Context, string, map[string]interface{}) error {
	return nil
}
func (s *stubStore) DeleteUser(context.Context, string) error                      { return nil }
func (s *stubStore) DeleteSwarm(context.Context, string) error                     { return nil }
func (s *stubStore) UpdateSwarm(context.Context, string, []firestore.Update) error { return nil }
func (s *stubStore) MutateSwarm(context.Context, string, func(*models.SwarmReport) ([]firestore.Update, error)) error {
	return nil
}
func (s *stubStore) GetAllUsers(context.Context) ([]models.User, error) { return nil, nil }
func (s *stubStore) GetSwarmByID(context.Context, string) (*models.SwarmReport, error) {
	return nil, nil
}
func (s *stubStore) UploadToGCS(context.Context, string, io.Reader, string) (string, error) {
	return "", nil
}

func TestIsValidReporterSessionID(t *testing.T) {
	if isValidReporterSessionID("") || isValidReporterSessionID("  ") || isValidReporterSessionID("null") || isValidReporterSessionID("undefined") {
		t.Fatal("expected blank/sentinel session IDs to be invalid")
	}
	tooLong := make([]byte, 65)
	for i := range tooLong {
		tooLong[i] = 'a'
	}
	if isValidReporterSessionID(string(tooLong)) {
		t.Fatal("expected >64 char session ID to be invalid")
	}
	if !isValidReporterSessionID("abc-123") {
		t.Fatal("expected normal session ID to be valid")
	}
}

func TestGetSwarmsScopesAndPrivacy(t *testing.T) {
	now := time.Now()
	old := now.Add(-30 * time.Hour)

	reports := []models.SwarmReport{
		{ID: "r1", OrgID: "org-a", Status: "Reported", ReportedTimestamp: now, ReporterName: "Ada", ReporterEmail: "ada@example.com", ReporterPhone: "555-0100", ReporterSessionID: "sess-1"},
		{ID: "r2", OrgID: "org-b", Status: "Reported", ReportedTimestamp: old, ReporterName: "Bob", ReporterEmail: "bob@example.com", ReporterPhone: "555-0101", ReporterSessionID: "sess-2"},
		{ID: "r3", OrgID: "org-a", Status: "Captured", ReportedTimestamp: old},
	}

	sessionCopy := append([]models.SwarmReport(nil), reports[:1]...)
	svc := NewSwarmService(&stubStore{allSwarms: reports, sessionSwarms: sessionCopy})
	ctx := context.Background()

	// Unauthenticated with no session ID receives empty slice.
	pubEmpty, err := svc.GetSwarms(ctx, "", nil)
	if err != nil || len(pubEmpty) != 0 {
		t.Fatalf("public empty: got %d err=%v", len(pubEmpty), err)
	}

	// Unauthenticated with valid reporter session ID has PII stripped.
	pubSess, err := svc.GetSwarms(ctx, "sess-1", nil)
	if err != nil || len(pubSess) != 1 {
		t.Fatalf("public session: got %d err=%v", len(pubSess), err)
	}
	if pubSess[0].ReporterName != "" || pubSess[0].ReporterEmail != "" || pubSess[0].ReporterPhone != "" || pubSess[0].ReporterSessionID != "" {
		t.Fatalf("expected reporter PII stripped for public caller, got %+v", pubSess[0])
	}

	// Collector sees only own org reports with PII intact.
	colA, err := svc.GetSwarms(ctx, "", &models.Session{Role: "collector", OrgID: "org-a"})
	if err != nil || len(colA) != 2 {
		t.Fatalf("collector org-a: want 2, got %d (err=%v)", len(colA), err)
	}
	if colA[0].ReporterEmail != "ada@example.com" || colA[1].DisplayStatus != "Captured" {
		t.Fatalf("unexpected collector org-a reports: %+v", colA)
	}

	// Site admin sees all clubs, and stale non-Captured reports show Archived.
	all, err := svc.GetSwarms(ctx, "", &models.Session{Role: "site_admin"})
	if err != nil || len(all) != 3 {
		t.Fatalf("site_admin: want 3, got %d (err=%v)", len(all), err)
	}
	if all[1].DisplayStatus != "Archived" {
		t.Fatalf("expected stale Reported swarm to display Archived, got %q", all[1].DisplayStatus)
	}

	// Store error propagates cleanly.
	errSvc := NewSwarmService(&stubStore{err: errors.New("boom")})
	if _, err := errSvc.GetSwarms(ctx, "", &models.Session{Role: "site_admin"}); err == nil {
		t.Fatal("expected store error to propagate")
	}
}
