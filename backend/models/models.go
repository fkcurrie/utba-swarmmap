// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package models

import "time"

// SwarmReport defines the structure for a swarm report (matches Firestore document)
type SwarmReport struct {
	ID                     string    `firestore:"-" json:"id"` // Firestore doc ID, not stored in doc fields
	OrgID                  string    `firestore:"orgID,omitempty" json:"orgID,omitempty"`
	Geohash4               string    `firestore:"geohash4,omitempty" json:"geohash4,omitempty"`
	ExpireAt               time.Time `firestore:"expireAt,omitempty" json:"-"`
	Latitude               float64   `firestore:"latitude" json:"latitude"`
	Longitude              float64   `firestore:"longitude" json:"longitude"`
	Description            string    `firestore:"description" json:"description"`
	Status                 string    `firestore:"status" json:"status"`
	ReportedTimestamp      time.Time `firestore:"reportedTimestamp" json:"reportedTimestamp"`
	VerificationTimestamp  time.Time `firestore:"verificationTimestamp,omitempty" json:"verificationTimestamp,omitempty"`
	CapturedTimestamp      time.Time `firestore:"capturedTimestamp,omitempty" json:"capturedTimestamp,omitempty"`
	LastUpdatedTimestamp   time.Time `firestore:"lastUpdatedTimestamp" json:"lastUpdatedTimestamp"`
	ReportedMediaURLs      []string  `firestore:"reportedMediaURLs,omitempty" json:"reportedMediaURLs,omitempty"`
	CapturedMediaURLs      []string  `firestore:"capturedMediaURLs,omitempty" json:"capturedMediaURLs,omitempty"`
	BeekeeperNotes         string    `firestore:"beekeeperNotes,omitempty" json:"beekeeperNotes,omitempty"`
	DisplayStatus          string    `firestore:"-" json:"displayStatus,omitempty"` // Transient, for frontend logic
	PossibleDuplicate      bool      `firestore:"possibleDuplicate,omitempty" json:"possibleDuplicate,omitempty"`
	NearestIntersection    string    `firestore:"nearestIntersection,omitempty" json:"nearestIntersection,omitempty"`
	AssignedCollectorID    string    `firestore:"assignedCollectorID,omitempty" json:"assignedCollectorID,omitempty"`
	AssignedCollectorEmail string    `firestore:"assignedCollectorEmail,omitempty" json:"assignedCollectorEmail,omitempty"`
	// Contact information for public reporters
	ReporterName          string    `firestore:"reporterName,omitempty" json:"reporterName,omitempty"`
	ReporterEmail         string    `firestore:"reporterEmail,omitempty" json:"reporterEmail,omitempty"`
	ReporterEmailVerified bool      `firestore:"reporterEmailVerified,omitempty" json:"reporterEmailVerified,omitempty"`
	EmailVerifyToken      string    `firestore:"emailVerifyToken,omitempty" json:"-"`
	EmailVerifySentAt     time.Time `firestore:"emailVerifySentAt,omitempty" json:"-"`
	ReporterPhone         string    `firestore:"reporterPhone,omitempty" json:"reporterPhone,omitempty"`
	PhoneLineType         string    `firestore:"phoneLineType,omitempty" json:"phoneLineType,omitempty"`
	PhoneVerified         bool      `firestore:"phoneVerified,omitempty" json:"phoneVerified,omitempty"`
	ReporterSessionID     string    `firestore:"reporterSessionID,omitempty" json:"reporterSessionID,omitempty"` // To track public user's reports
}

// User defines the structure for swarm collectors and admins
type User struct {
	ID                  string    `json:"id" firestore:"-"`
	OrgID               string    `json:"orgID,omitempty" firestore:"orgID,omitempty"`
	Email               string    `json:"email" firestore:"email"`
	Phone               string    `json:"phone" firestore:"phone"`
	Name                string    `json:"name" firestore:"name"`
	Location            string    `json:"location" firestore:"location"`
	Role                string    `json:"role" firestore:"role"`       // "site_admin", "collector_admin", or "collector"
	Status              string    `json:"status" firestore:"status"`   // "pending" or "approved"
	PasswordHash        string    `json:"-" firestore:"password_hash"` // Hashed password
	EmailVerified       bool      `json:"email_verified" firestore:"email_verified"`
	VerificationToken   string    `json:"-" firestore:"verification_token"`
	ResetToken          string    `json:"-" firestore:"reset_token"`
	ResetTokenExpiresAt time.Time `json:"-" firestore:"reset_token_expires_at"`
	TokenVersion        int       `json:"-" firestore:"token_version"`
	CreatedAt           time.Time `json:"created_at" firestore:"created_at"`

	// Experience fields for collector application
	ExperienceYears int    `json:"experience_years" firestore:"experience_years"`
	Equipment       string `json:"equipment" firestore:"equipment"`
	CompetencyNotes string `json:"competency_notes" firestore:"competency_notes"`
}

// Session defines user session structure
type Session struct {
	UserID       string    `json:"userID"`
	OrgID        string    `json:"orgID,omitempty" firestore:"orgID,omitempty"`
	Username     string    `json:"username"`
	Role         string    `json:"role"`
	AuthProvider string    `json:"authProvider,omitempty" firestore:"authProvider,omitempty"` // "google" or "password"
	TokenVersion int       `json:"tokenVersion,omitempty" firestore:"tokenVersion,omitempty"`
	ExpiresAt    time.Time `json:"expiresAt"`
	CSRFToken    string    `json:"csrfToken"`
}
