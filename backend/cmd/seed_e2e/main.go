// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

// CLI-only E2E seeder. Refuses to run against production unless explicitly
// targeting the Firestore emulator (FIRESTORE_EMULATOR_HOST) or staging
// (ALLOW_STAGING_SEED=true).
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/fkcurrie/utba-swarmmap/models"
	"golang.org/x/crypto/bcrypt"
)

const emulatorDefaultPassword = "QaTestPassword123!" // #nosec G101 -- emulator-only fixture

type seedConfig struct {
	emulatorHost string
	allowStaging bool
	projectID    string
	password     string
}

func resolveSeedConfig(getenv func(string) string) (seedConfig, error) {
	cfg := seedConfig{
		emulatorHost: getenv("FIRESTORE_EMULATOR_HOST"),
		allowStaging: getenv("ALLOW_STAGING_SEED") == "true",
		projectID:    getenv("GCP_PROJECT_ID"),
		password:     getenv("E2E_SEED_PASSWORD"),
	}
	if cfg.emulatorHost == "" && !cfg.allowStaging {
		return cfg, fmt.Errorf("refusing to seed: set FIRESTORE_EMULATOR_HOST or ALLOW_STAGING_SEED=true")
	}
	if cfg.projectID == "" {
		cfg.projectID = "utba-swarmmap"
	}
	if cfg.password == "" {
		if cfg.emulatorHost == "" {
			return cfg, fmt.Errorf("E2E_SEED_PASSWORD is required when ALLOW_STAGING_SEED=true")
		}
		cfg.password = emulatorDefaultPassword
	}
	return cfg, nil
}

func buildSeedFixtures(passwordHash string, now time.Time) ([]models.Organization, map[string]models.User, []models.SwarmReport) {
	orgs := []models.Organization{
		{
			ID:               "qa-club-a",
			Slug:             "qa-club-toronto",
			Name:             "QA Club Toronto",
			OrgType:          "Club",
			Status:           "verified",
			IsTest:           true,
			DataRegion:       "nam",
			PreferredCountry: "CA",
			DefaultCenter:    models.GeoPoint{Lat: 43.6532, Lng: -79.3832},
			DefaultZoom:      11,
			Timezone:         "America/Toronto",
			Locale:           "en-CA",
			UnitSystem:       "metric",
			RetentionDays:    30,
			ServiceArea:      models.ServiceArea{Type: "radius", Center: models.GeoPoint{Lat: 43.6532, Lng: -79.3832}, RadiusKm: 30},
			ContactEmail:     "qa-club-a@example.org",
			SchemaVersion:    1,
		},
		{
			ID:               "qa-club-b",
			Slug:             "qa-club-cape-town",
			Name:             "QA Club Cape Town",
			OrgType:          "Club",
			Status:           "verified",
			IsTest:           true,
			DataRegion:       "africa-south1",
			PreferredCountry: "ZA",
			DefaultCenter:    models.GeoPoint{Lat: -33.9249, Lng: 18.4241},
			DefaultZoom:      11,
			Timezone:         "Africa/Johannesburg",
			Locale:           "en-ZA",
			UnitSystem:       "metric",
			RetentionDays:    30,
			ServiceArea:      models.ServiceArea{Type: "radius", Center: models.GeoPoint{Lat: -33.9249, Lng: 18.4241}, RadiusKm: 30},
			ContactEmail:     "qa-club-b@example.org",
			SchemaVersion:    1,
		},
	}
	users := map[string]models.User{
		"qa-site-admin": {
			Email: "qa-site-admin@example.org", Name: "QA Site Admin", Role: "site_admin",
			Status: "approved", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
		},
		"qa-admin-a": {
			OrgID: "qa-club-a", Email: "qa-admin-a@example.org", Name: "Admin Toronto", Role: "collector_admin",
			Status: "approved", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
		},
		"qa-collector-a": {
			OrgID: "qa-club-a", Email: "qa-collector-a@example.org", Name: "Alice Catcher", Role: "collector",
			Status: "approved", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
		},
		"qa-admin-b": {
			OrgID: "qa-club-b", Email: "qa-admin-b@example.org", Name: "Admin Cape Town", Role: "collector_admin",
			Status: "approved", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
		},
		"qa-collector-b": {
			OrgID: "qa-club-b", Email: "qa-collector-b@example.org", Name: "Bob Catcher", Role: "collector",
			Status: "approved", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
		},
		"qa-pending-a": {
			OrgID: "qa-club-a", Email: "qa-pending-a@example.org", Name: "Pending Catcher", Role: "collector",
			Status: "pending", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
		},
	}
	swarms := []models.SwarmReport{
		{
			ID: "qa-swarm-a", OrgID: "qa-club-a", Geohash4: "dpz8", ExpireAt: now.Add(30 * 24 * time.Hour),
			Latitude: 43.6532, Longitude: -79.3832, Description: "Cluster on maple branch",
			Status: "Reported", ReportedTimestamp: now, LastUpdatedTimestamp: now,
			NearestIntersection: "Queen & Broadview", ReporterName: "QA Reporter A", ReporterPhone: "555-0101",
		},
		{
			ID: "qa-swarm-b", OrgID: "qa-club-b", Geohash4: "k3vp", ExpireAt: now.Add(30 * 24 * time.Hour),
			Latitude: -33.9249, Longitude: 18.4241, Description: "Swarm near garden hedge",
			Status: "Reported", ReportedTimestamp: now, LastUpdatedTimestamp: now,
			NearestIntersection: "Long Street & Wale", ReporterName: "QA Reporter B", ReporterPhone: "555-0102",
		},
	}
	return orgs, users, swarms
}

func main() {
	cfg, err := resolveSeedConfig(os.Getenv)
	if err != nil {
		slog.Error("Invalid seed configuration", "error", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := firestore.NewClient(ctx, cfg.projectID)
	if err != nil {
		slog.Error("Failed to connect to Firestore", "error", err)
		os.Exit(1)
	}
	defer func() { _ = client.Close() }()

	hash, err := bcrypt.GenerateFromPassword([]byte(cfg.password), bcrypt.DefaultCost)
	if err != nil {
		slog.Error("Failed to hash password", "error", err)
		os.Exit(1)
	}

	orgs, users, swarms := buildSeedFixtures(string(hash), time.Now())
	for _, o := range orgs {
		if _, err := client.Collection("organizations").Doc(o.ID).Set(ctx, o); err != nil {
			slog.Error("Failed to seed org", "id", o.ID, "error", err)
			os.Exit(1)
		}
	}
	for id, u := range users {
		if _, err := client.Collection("users").Doc(id).Set(ctx, u); err != nil {
			slog.Error("Failed to seed user", "id", id, "error", err)
			os.Exit(1)
		}
	}
	for _, s := range swarms {
		if _, err := client.Collection("swarms").Doc(s.ID).Set(ctx, s); err != nil {
			slog.Error("Failed to seed swarm", "id", s.ID, "error", err)
			os.Exit(1)
		}
	}

	slog.Info("Seeded E2E organizations, users, and swarms", "project", cfg.projectID, "emulator", cfg.emulatorHost != "")
}
