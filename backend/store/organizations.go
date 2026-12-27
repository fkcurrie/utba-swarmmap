// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package store

import (
	"context"
	"fmt"

	"github.com/fkcurrie/utba-swarmmap/models"
	"google.golang.org/api/iterator"
)

const organizationsCollection = "organizations"

// OrgStorer defines non-PII organization registry operations.
type OrgStorer interface {
	UpsertOrganization(ctx context.Context, org models.Organization) error
	GetOrganizationBySlug(ctx context.Context, slug string) (*models.Organization, error)
	ListOrganizations(ctx context.Context) ([]models.Organization, error)
}

// UpsertOrganization creates or updates an organization document keyed by org.ID.
func (s *Store) UpsertOrganization(ctx context.Context, org models.Organization) error {
	_, err := s.FirestoreClient.Collection(organizationsCollection).Doc(org.ID).Set(ctx, org)
	if err != nil {
		return fmt.Errorf("failed to upsert organization %s: %w", org.ID, err)
	}
	return nil
}

// GetOrganizationBySlug returns the first organization matching slug, or nil if absent.
func (s *Store) GetOrganizationBySlug(ctx context.Context, slug string) (*models.Organization, error) {
	iter := s.FirestoreClient.Collection(organizationsCollection).Where("slug", "==", slug).Documents(ctx)
	defer iter.Stop()

	doc, err := iter.Next()
	if err == iterator.Done {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query organization by slug: %w", err)
	}
	var org models.Organization
	if err := doc.DataTo(&org); err != nil {
		return nil, fmt.Errorf("failed to decode organization: %w", err)
	}
	org.ID = doc.ID()
	return &org, nil
}

// ListOrganizations returns all organizations in the registry.
func (s *Store) ListOrganizations(ctx context.Context) ([]models.Organization, error) {
	iter := s.FirestoreClient.Collection(organizationsCollection).Documents(ctx)
	defer iter.Stop()

	out := []models.Organization{}
	for {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to iterate organizations: %w", err)
		}
		var org models.Organization
		if err := doc.DataTo(&org); err != nil {
			continue
		}
		org.ID = doc.ID()
		out = append(out, org)
	}
	return out, nil
}

// SeedTestOrganizations idempotently seeds one test club per region (nam, eur, apj).
func SeedTestOrganizations(ctx context.Context, s OrgStorer) error {
	for _, org := range models.TestOrganizations() {
		if err := s.UpsertOrganization(ctx, org); err != nil {
			return err
		}
	}
	return nil
}
