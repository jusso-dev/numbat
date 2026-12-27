package store

import (
	"context"
	"testing"
	"time"
)

func TestLatestScanRunsLeavesOutWhatHasBeenFixed(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	save := func(kind, target string, when time.Time, titles ...string) {
		t.Helper()
		run := &ScanRun{ScanType: kind, Target: target, StartedAt: when, CompletedAt: when}
		for _, title := range titles {
			run.Findings = append(run.Findings, ScanFinding{Severity: "high", Category: "port", Title: title})
		}
		if err := st.SaveScanRun(ctx, run); err != nil {
			t.Fatal(err)
		}
	}
	save("external", "Portal.example.org", at, "RDP is open")
	save("external", "portal.example.org", at.Add(time.Hour))
	save("lan", "10.0.0.0/24", at, "Telnet is open")
	save("owasp", "portal.example.org", at, "No HSTS")
	// Two scans in the same second: the one saved last is the newest.
	save("external", "mail.example.org", at, "SMTP is open")
	save("external", "mail.example.org", at)

	runs, err := st.LatestScanRuns(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, r := range runs {
		for _, f := range r.Findings {
			found[f.Title] = true
		}
	}
	if len(runs) != 4 || len(found) != 2 || !found["Telnet is open"] || !found["No HSTS"] {
		t.Fatalf("want 4 targets with only the problems that are still there, got %d targets and %v", len(runs), found)
	}
	all, err := st.ListScanRuns(ctx, "external")
	if err != nil || len(all) != 4 {
		t.Fatalf("the history keeps every scan, got %d (%v)", len(all), err)
	}
}
