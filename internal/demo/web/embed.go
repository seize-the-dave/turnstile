// Package web embeds the Go-only static HTML, CSS, and JavaScript assets for
// the Turnstile demo playground UI using Go's standard [embed.FS]
// (https://pkg.go.dev/embed; see AGENTS.md).
package web

import "embed"

// FS holds the embedded static playground UI assets under static/* served by
// the demo server without an external frontend build pipeline.
//
//go:embed static/*
var FS embed.FS
