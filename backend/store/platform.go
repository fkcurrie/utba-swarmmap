// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/google/uuid"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	auditLogsCollection = "audit_logs"
	platformCollection  = "platform"
	platformConfigDocID = "config"
)

// PlatformStorer handles append-only platform audit logs and runtime kill switches.
type PlatformStorer interface {
	AppendAuditLog(ctx context.Context, entry models.AuditLogEntry) error
	GetRecentAuditLogs(ctx context.Context, limit int) ([]models.AuditLogEntry, error)
	GetPlatformConfig(ctx context.Context) (*models.PlatformConfig, error)
	SavePlatformConfig(ctx context.Context, cfg models.PlatformConfig) error
}

// AppendAuditLog writes a new immutable audit_logs entry using a fresh UUID document ID.
func (s *Store) AppendAuditLog(ctx context.Context, entry models.AuditLogEntry) error {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	id := uuid.New().String()
	_, err := s.FirestoreClient.Collection(auditLogsCollection).Doc(id).Set(ctx, entry)
	if err != nil {
		return fmt.Errorf("failed to append audit log: %w", err)
	}
	return nil
}

// GetRecentAuditLogs reads up to limit audit log entries.
func (s *Store) GetRecentAuditLogs(ctx context.Context, limit int) ([]models.AuditLogEntry, error) {
	if limit <= 0 {
		limit = 50
	}
	iter := s.FirestoreClient.Collection(auditLogsCollection).Documents(ctx)
	defer iter.Stop()

	entries := []models.AuditLogEntry{}
	for len(entries) < limit {
		doc, err := iter.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("failed to iterate audit logs: %w", err)
		}
		var e models.AuditLogEntry
		if err := doc.DataTo(&e); err != nil {
			continue
		}
		e.ID = doc.ID()
		entries = append(entries, e)
	}
	return entries, nil
}

// GetPlatformConfig reads platform/config, returning defaults if not yet created.
func (s *Store) GetPlatformConfig(ctx context.Context) (*models.PlatformConfig, error) {
	doc, err := s.FirestoreClient.Collection(platformCollection).Doc(platformConfigDocID).Get(ctx)
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return &models.PlatformConfig{
				ReadOnlyRegions:     map[string]bool{},
				PausedOrgIDs:        map[string]bool{},
				DeployFreezeRegions: map[string]bool{},
			}, nil
		}
		return nil, fmt.Errorf("failed to get platform config: %w", err)
	}
	if doc == nil || !doc.Exists() {
		return &models.PlatformConfig{
			ReadOnlyRegions:     map[string]bool{},
			PausedOrgIDs:        map[string]bool{},
			DeployFreezeRegions: map[string]bool{},
		}, nil
	}
	var cfg models.PlatformConfig
	if err := doc.DataTo(&cfg); err != nil {
		return nil, fmt.Errorf("failed to decode platform config: %w", err)
	}
	if cfg.ReadOnlyRegions == nil {
		cfg.ReadOnlyRegions = map[string]bool{}
	}
	if cfg.PausedOrgIDs == nil {
		cfg.PausedOrgIDs = map[string]bool{}
	}
	if cfg.DeployFreezeRegions == nil {
		cfg.DeployFreezeRegions = map[string]bool{}
	}
	return &cfg, nil
}

// SavePlatformConfig persists runtime kill switches and deploy-freeze flags.
func (s *Store) SavePlatformConfig(ctx context.Context, cfg models.PlatformConfig) error {
	cfg.UpdatedAt = time.Now().UTC()
	_, err := s.FirestoreClient.Collection(platformCollection).Doc(platformConfigDocID).Set(ctx, cfg)
	if err != nil {
		return fmt.Errorf("failed to save platform config: %w", err)
	}
	return nil
}
