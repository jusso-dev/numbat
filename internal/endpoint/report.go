package endpoint

import (
	"bytes"
	_ "embed"
	"html/template"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/brand"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/internal/when"
)

//go:embed report.html
var reportTemplate string

var reportHTML = template.Must(template.New("endpoint").Funcs(template.FuncMap{
	"logo":     brand.Logo,
	"date":     when.Date,
	"dateTime": when.Time,
	"join":     func(items []string) string { return strings.Join(items, ", ") },
	"either":   func(items []string) string { return strings.Join(items, "; ") },
}).Parse(reportTemplate))

// Report is everything Numbat knows about one endpoint, for a ticket or for someone responding to an incident.
type Report struct {
	OrganisationName string
	PreparedBy       string
	At               time.Time
	Device           *store.Device
	Problems         []Problem
	Updates          []vuln.Update
	Paths            []attackpath.DiscoveredPath
}

// Important lists what people have said this endpoint matters for.
func (r Report) Important() []string {
	var out []string
	for _, tag := range r.Device.Tags {
		if name, ok := strings.CutPrefix(tag, "crown-jewel:"); ok {
			out = append(out, strings.ReplaceAll(name, "-", " "))
		}
	}
	return out
}

// Stops lists the fixes that close a path by themselves.
func (r Report) Stops(p attackpath.DiscoveredPath) []string {
	var out []string
	for _, fix := range p.BreakTheChain {
		if fix.Breaks {
			out = append(out, fix.Title)
		}
	}
	return out
}

// Searches lists each search for signs of an attack once.
func (r Report) Searches() []string {
	var out []string
	for _, p := range r.Paths {
		if q := strings.TrimSpace(p.DefenderKQL); q != "" && !slices.Contains(out, q) {
			out = append(out, q)
		}
	}
	return out
}

// HTML writes the report as one file that opens anywhere and needs nothing else.
func (r Report) HTML() ([]byte, error) {
	var b bytes.Buffer
	if err := reportHTML.Execute(&b, r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
