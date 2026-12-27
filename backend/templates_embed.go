// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package main

import (
	"embed"
	"html/template"
)

// embeddedTemplates bundles all HTML templates into the single Go binary.
//
//go:embed templates/*.html
var embeddedTemplates embed.FS

func parseAppTemplates() (*template.Template, error) {
	funcs := template.FuncMap{
		"add": func(a, b int) int {
			return a + b
		},
	}
	return template.New("").Funcs(funcs).ParseFS(embeddedTemplates, "templates/*.html")
}
