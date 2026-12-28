// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package releasenotes

import "testing"

func TestLoadEmbeddedReleaseNotes(t *testing.T) {
	entries, err := Load()
	if err != nil {
		t.Fatalf("Load() failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected at least one embedded release note entry")
	}
}

func TestGroupByMonth(t *testing.T) {
	entries := []Entry{
		{Version: "1.2.0", Date: "2026-12-28", Title: "Isolation"},
		{Version: "1.1.0", Date: "2026-12-10", Title: "Regions"},
		{Version: "1.0.0", Date: "2026-11-15", Title: "Launch"},
		{Version: "0.9.0", Date: "invalid-date", Title: "Fallback"},
	}

	groups := GroupByMonth(entries)
	if len(groups) != 3 {
		t.Fatalf("expected 3 groups, got %d: %+v", len(groups), groups)
	}
	if groups[0].Month != "December 2026" || len(groups[0].Entries) != 2 {
		t.Fatalf("unexpected first group: %+v", groups[0])
	}
	if groups[1].Month != "November 2026" || len(groups[1].Entries) != 1 {
		t.Fatalf("unexpected second group: %+v", groups[1])
	}
	if groups[2].Month != "invalid-date" {
		t.Fatalf("expected unparseable date to fall back verbatim, got %q", groups[2].Month)
	}
}
