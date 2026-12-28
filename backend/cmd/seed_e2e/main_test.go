// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/api/option"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveSeedConfig(t *testing.T) {
	if _, err := resolveSeedConfig(envMap(map[string]string{})); err == nil {
		t.Fatal("expected refusal when neither emulator nor ALLOW_STAGING_SEED is set")
	}
	if _, err := resolveSeedConfig(envMap(map[string]string{"ALLOW_STAGING_SEED": "true"})); err == nil {
		t.Fatal("expected refusal when staging seed lacks E2E_SEED_PASSWORD")
	}
	cfg, err := resolveSeedConfig(envMap(map[string]string{"FIRESTORE_EMULATOR_HOST": "localhost:8081"}))
	if err != nil || cfg.projectID != "utba-swarmmap" || cfg.bucketName != "utba-swarmmap-media" || cfg.password == "" {
		t.Fatalf("unexpected emulator config: %+v err=%v", cfg, err)
	}
	stCfg, err := resolveSeedConfig(envMap(map[string]string{
		"ALLOW_STAGING_SEED": "true",
		"GCP_PROJECT_ID":     "swarmmap-staging",
		"E2E_SEED_PASSWORD":  "StrongSecretPassword!",
	}))
	if err != nil || stCfg.projectID != "swarmmap-staging" || stCfg.password != "StrongSecretPassword!" {
		t.Fatalf("unexpected staging config: %+v err=%v", stCfg, err)
	}
}

func TestBuildSeedFixtures(t *testing.T) {
	orgs, users, swarms := buildSeedFixtures("hashed", time.Now())
	if len(orgs) != 2 || len(users) != 9 || len(swarms) != 4 {
		t.Fatalf("unexpected fixture counts: orgs=%d users=%d swarms=%d", len(orgs), len(users), len(swarms))
	}
	for _, o := range orgs {
		if !o.IsTest || o.Status != "verified" {
			t.Fatalf("QA org %s must be verified and marked isTest", o.ID)
		}
	}
	for id, u := range users {
		wantStatus := "approved"
		if id == "qa-pending-a" || id == "qa-pending-reject" {
			wantStatus = "pending"
		}
		if !u.EmailVerified || u.Status != wantStatus || u.PasswordHash != "hashed" {
			t.Fatalf("QA user %s must be verified, %s, and hashed (got %+v)", id, wantStatus, u.Status)
		}
	}
}

func TestEnsureEmulatorBucket(t *testing.T) {
	ctx := context.Background()

	// 1. Bucket already exists.
	existing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"utba-swarmmap-media"}`))
	}))
	defer existing.Close()
	if err := ensureEmulatorBucket(ctx, "utba-swarmmap", "utba-swarmmap-media",
		option.WithEndpoint(existing.URL), option.WithoutAuthentication()); err != nil {
		t.Fatalf("expected existing bucket to succeed: %v", err)
	}

	// 2. Bucket missing -> created cleanly.
	created := false
	missing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found"}}`))
			return
		}
		created = true
		_, _ = w.Write([]byte(`{"name":"utba-swarmmap-media"}`))
	}))
	defer missing.Close()
	if err := ensureEmulatorBucket(ctx, "utba-swarmmap", "utba-swarmmap-media",
		option.WithEndpoint(missing.URL), option.WithoutAuthentication()); err != nil {
		t.Fatalf("expected missing bucket creation to succeed: %v", err)
	}
	if !created {
		t.Fatal("expected POST create request for missing bucket")
	}

	// 3. Bucket create race returns 409 -> treated as success.
	conflict := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found"}}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":{"code":409,"message":"already exists"}}`))
	}))
	defer conflict.Close()
	if err := ensureEmulatorBucket(ctx, "utba-swarmmap", "utba-swarmmap-media",
		option.WithEndpoint(conflict.URL), option.WithoutAuthentication()); err != nil {
		t.Fatalf("expected 409 conflict to be ignored idempotently: %v", err)
	}

	// 4. Non-retryable client error surfaces immediately.
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found"}}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"forbidden"}}`))
	}))
	defer failing.Close()
	if err := ensureEmulatorBucket(ctx, "utba-swarmmap", "utba-swarmmap-media",
		option.WithEndpoint(failing.URL), option.WithoutAuthentication()); err == nil {
		t.Fatal("expected 403 error from bucket creation to propagate")
	}

	// 5. Non-404 error from bucket Attrs surfaces immediately without calling Create.
	createCalled := false
	attrsErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			createCalled = true
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":403,"message":"forbidden"}}`))
	}))
	defer attrsErr.Close()
	if err := ensureEmulatorBucket(ctx, "utba-swarmmap", "utba-swarmmap-media",
		option.WithEndpoint(attrsErr.URL), option.WithoutAuthentication()); err == nil {
		t.Fatal("expected 403 error from bucket Attrs to propagate")
	}
	if createCalled {
		t.Fatal("expected Create not to be called after non-404 Attrs error")
	}
}
