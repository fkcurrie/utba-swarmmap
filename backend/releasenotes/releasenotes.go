// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package releasenotes

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"time"
)

//go:embed release_notes.json
var embeddedJSON []byte

// Entry represents a single user-facing release note item.
type Entry struct {
	Version     string `json:"version"`
	Date        string `json:"date"`
	Category    string `json:"category"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// MonthGroup groups release note entries under a calendar month heading.
type MonthGroup struct {
	Month   string
	Entries []Entry
}

// Load parses embedded release_notes.json entries.
func Load() ([]Entry, error) {
	var entries []Entry
	if err := json.Unmarshal(embeddedJSON, &entries); err != nil {
		return nil, fmt.Errorf("failed to parse embedded release_notes.json: %w", err)
	}
	return entries, nil
}

// GroupByMonth groups entries by "January 2006" preserving input order.
func GroupByMonth(entries []Entry) []MonthGroup {
	indexByKey := make(map[string]int)
	var groups []MonthGroup
	for _, e := range entries {
		month := e.Date
		if t, err := time.Parse("2006-01-02", e.Date); err == nil {
			month = t.Format("January 2006")
		}
		if idx, ok := indexByKey[month]; ok {
			groups[idx].Entries = append(groups[idx].Entries, e)
		} else {
			indexByKey[month] = len(groups)
			groups = append(groups, MonthGroup{
				Month:   month,
				Entries: []Entry{e},
			})
		}
	}
	return groups
}
