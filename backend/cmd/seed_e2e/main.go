// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

// CLI-only E2E seeder. Refuses to run against production unless explicitly
// targeting the Firestore emulator (FIRESTORE_EMULATOR_HOST) or staging
// (ALLOW_STAGING_SEED=true).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
	"github.com/fkcurrie/utba-swarmmap/models"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

const emulatorDefaultPassword = "QaTestPassword123!" // #nosec G101 -- emulator-only fixture

type seedConfig struct {
	emulatorHost        string
	storageEmulatorHost string
	bucketName          string
	allowStaging        bool
	projectID           string
	password            string
}

func resolveSeedConfig(getenv func(string) string) (seedConfig, error) {
	cfg := seedConfig{
		emulatorHost:        getenv("FIRESTORE_EMULATOR_HOST"),
		storageEmulatorHost: getenv("STORAGE_EMULATOR_HOST"),
		bucketName:          getenv("GCS_BUCKET_NAME"),
		allowStaging:        getenv("ALLOW_STAGING_SEED") == "true",
		projectID:           getenv("GCP_PROJECT_ID"),
		password:            getenv("E2E_SEED_PASSWORD"),
	}
	if cfg.emulatorHost == "" && !cfg.allowStaging {
		return cfg, fmt.Errorf("refusing to seed: set FIRESTORE_EMULATOR_HOST or ALLOW_STAGING_SEED=true")
	}
	if cfg.projectID == "" {
		cfg.projectID = "utba-swarmmap"
	}
	if cfg.bucketName == "" {
		cfg.bucketName = "utba-swarmmap-media"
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
		"qa-pending-reject": {
			OrgID: "qa-club-a", Email: "qa-pending-reject@example.org", Name: "Pending Reject Catcher", Role: "collector",
			Status: "pending", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
		},
		"qa-user-promote": {
			OrgID: "qa-club-a", Email: "qa-user-promote@example.org", Name: "Promote Candidate", Role: "collector",
			Status: "approved", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
		},
		"qa-user-reset": {
			OrgID: "qa-club-a", Email: "qa-user-reset@example.org", Name: "Reset Candidate", Role: "collector",
			Status: "approved", EmailVerified: true, PasswordHash: passwordHash, CreatedAt: now,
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
			ID: "qa-swarm-a-claim", OrgID: "qa-club-a", Geohash4: "dpz8", ExpireAt: now.Add(30 * 24 * time.Hour),
			Latitude: 43.6578, Longitude: -79.3999, Description: "Cluster for claim and JSON update check",
			Status: "Reported", ReportedTimestamp: now, LastUpdatedTimestamp: now,
			NearestIntersection: "Spadina & College", ReporterName: "QA Reporter Claim", ReporterPhone: "555-0103",
		},
		{
			ID: "qa-swarm-a-delete", OrgID: "qa-club-a", Geohash4: "dpz8", ExpireAt: now.Add(30 * 24 * time.Hour),
			Latitude: 43.6653, Longitude: -79.4112, Description: "Cluster for admin delete check",
			Status: "Reported", ReportedTimestamp: now, LastUpdatedTimestamp: now,
			NearestIntersection: "Bathurst & Bloor", ReporterName: "QA Reporter Delete", ReporterPhone: "555-0104",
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

// ensureEmulatorBucket creates the media bucket in fake-gcs-server so unmocked
// photo uploads succeed in local/CI emulator runs.
func ensureEmulatorBucket(ctx context.Context, projectID, bucketName string, opts ...option.ClientOption) error {
	storageClient, err := storage.NewClient(ctx, opts...)
	if err != nil {
		return err
	}
	defer func() { _ = storageClient.Close() }()

	bucket := storageClient.Bucket(bucketName)
	if _, err := bucket.Attrs(ctx); err == nil {
		return nil
	} else if !errors.Is(err, storage.ErrBucketNotExist) {
		return err
	}
	if err := bucket.Create(ctx, projectID, nil); err != nil {
		var apiErr *googleapi.Error
		if errors.As(err, &apiErr) && apiErr.Code == http.StatusConflict {
			return nil
		}
		return err
	}
	return nil
}

func main() {
	cfg, err := resolveSeedConfig(os.Getenv)
	if err != nil {
		slog.Error("Invalid seed configuration", "error", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if cfg.storageEmulatorHost != "" {
		if err := ensureEmulatorBucket(ctx, cfg.projectID, cfg.bucketName); err != nil {
			slog.Error("Failed to ensure GCS emulator bucket", "bucket", cfg.bucketName, "error", err)
			os.Exit(1)
		}
		slog.Info("Ensured GCS emulator bucket", "bucket", cfg.bucketName, "host", cfg.storageEmulatorHost)
	}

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
