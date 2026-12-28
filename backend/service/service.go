// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package service

import (
	"context"
	"strings"
	"time"

	"github.com/fkcurrie/utba-swarmmap/models"
	"github.com/fkcurrie/utba-swarmmap/store"
)

// SwarmService defines the business logic for swarm operations.
type SwarmService interface {
	GetSwarms(ctx context.Context, sessionID string, user *models.Session) ([]models.SwarmReport, error)
	// Add other methods here as we refactor
}

type swarmService struct {
	store store.Storer
}

// NewSwarmService creates a new SwarmService.
func NewSwarmService(s store.Storer) SwarmService {
	return &swarmService{
		store: s,
	}
}

func isValidReporterSessionID(sessionID string) bool {
	s := strings.TrimSpace(sessionID)
	if s == "" || s == "null" || s == "undefined" || len(s) > 64 {
		return false
	}
	return true
}

func (s *swarmService) GetSwarms(ctx context.Context, sessionID string, session *models.Session) ([]models.SwarmReport, error) {
	var currentReports []models.SwarmReport
	var err error

	isCollector := session != nil && (session.Role == "collector" || session.Role == "collector_admin" || session.Role == "site_admin")

	if isCollector && sessionID == "" {
		currentReports, err = s.store.GetAllSwarms(ctx)
	} else if isValidReporterSessionID(sessionID) {
		currentReports, err = s.store.GetSwarmsBySessionID(ctx, strings.TrimSpace(sessionID))
	} else {
		// Public request: return nothing to protect privacy and prevent unauthorized interference.
		// In the future, this could return a "general overview" (e.g. counts per region)
		return []models.SwarmReport{}, nil
	}

	if err != nil {
		return nil, err
	}

	filtered := currentReports
	if isCollector && sessionID == "" && session.Role != "site_admin" {
		filtered = make([]models.SwarmReport, 0, len(currentReports))
		for _, r := range currentReports {
			if r.OrgID == session.OrgID {
				filtered = append(filtered, r)
			}
		}
	} else if !isCollector {
		// Hide confirmed spam/false alarms from public and reporter views.
		filtered = make([]models.SwarmReport, 0, len(currentReports))
		for _, r := range currentReports {
			if r.Status != "Spam" {
				filtered = append(filtered, r)
			}
		}
	}

	for i := range filtered {
		filtered[i].DisplayStatus = filtered[i].Status
		if filtered[i].Status != "Captured" && filtered[i].Status != "Spam" && time.Since(filtered[i].ReportedTimestamp).Hours() > 24 {
			filtered[i].DisplayStatus = "Archived"
		}

		// Privacy: Clear reporter details if not a collector/admin
		if !isCollector {
			filtered[i].ReporterName = ""
			filtered[i].ReporterEmail = ""
			filtered[i].ReporterPhone = ""
			filtered[i].ReporterSessionID = ""
		}
	}

	return filtered, nil
}
