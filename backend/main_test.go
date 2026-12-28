// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package main

import (
	"testing"
)

func TestParseAppTemplates(t *testing.T) {
	tmpl, err := parseAppTemplates()
	if err != nil {
		t.Fatalf("parseAppTemplates failed: %v", err)
	}
	for _, name := range []string{"index.html", "map.html", "about.html", "changelog.html", "terms.html", "privacy.html", "platform.html", "login.html"} {
		if tmpl.Lookup(name) == nil {
			t.Errorf("expected embedded template %q to be present", name)
		}
	}
}
