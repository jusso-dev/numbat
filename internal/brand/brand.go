// Package brand holds the Numbat logo for the documents the server makes.
package brand

import (
	_ "embed"
	"html/template"
)

//go:embed logo.svg
var logo string

// Logo is the drawing, ready to put in an HTML template.
func Logo() template.HTML { return template.HTML(logo) } //nolint:gosec // a constant compiled into the server
