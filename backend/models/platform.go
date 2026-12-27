// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package models

import "time"

// AuditLogEntry is an append-only record of a platform-admin action.
type AuditLogEntry struct {
	ID          string                 `firestore:"-" json:"id"`
	Actor       string                 `firestore:"actor" json:"actor"`
	Action      string                 `firestore:"action" json:"action"`
	TargetOrgID string                 `firestore:"targetOrgID,omitempty" json:"targetOrgID,omitempty"`
	Reason      string                 `firestore:"reason" json:"reason"`
	Timestamp   time.Time              `firestore:"timestamp" json:"timestamp"`
	Before      map[string]interface{} `firestore:"before,omitempty" json:"before,omitempty"`
	After       map[string]interface{} `firestore:"after,omitempty" json:"after,omitempty"`
}

// PlatformConfig holds runtime kill switches and per-region deploy-freeze flags.
type PlatformConfig struct {
	PauseIntake         bool            `firestore:"pauseIntake" json:"pauseIntake"`
	DisableAI           bool            `firestore:"disableAI" json:"disableAI"`
	ReadOnlyRegions     map[string]bool `firestore:"readOnlyRegions,omitempty" json:"readOnlyRegions,omitempty"`
	PausedOrgIDs        map[string]bool `firestore:"pausedOrgIDs,omitempty" json:"pausedOrgIDs,omitempty"`
	DeployFreezeRegions map[string]bool `firestore:"deployFreezeRegions,omitempty" json:"deployFreezeRegions,omitempty"`
	UpdatedAt           time.Time       `firestore:"updatedAt" json:"updatedAt"`
	UpdatedBy           string          `firestore:"updatedBy,omitempty" json:"updatedBy,omitempty"`
}
