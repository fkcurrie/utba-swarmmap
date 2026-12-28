// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package main

import (
	"testing"
	"time"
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
	if err != nil || cfg.projectID != "utba-swarmmap" || cfg.password == "" {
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
	if len(orgs) != 2 || len(users) != 6 || len(swarms) != 2 {
		t.Fatalf("unexpected fixture counts: orgs=%d users=%d swarms=%d", len(orgs), len(users), len(swarms))
	}
	for _, o := range orgs {
		if !o.IsTest || o.Status != "verified" {
			t.Fatalf("QA org %s must be verified and marked isTest", o.ID)
		}
	}
	for id, u := range users {
		wantStatus := "approved"
		if id == "qa-pending-a" {
			wantStatus = "pending"
		}
		if !u.EmailVerified || u.Status != wantStatus || u.PasswordHash != "hashed" {
			t.Fatalf("QA user %s must be verified, %s, and hashed (got %+v)", id, wantStatus, u.Status)
		}
	}
}
