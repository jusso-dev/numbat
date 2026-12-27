package scanner

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
)

// LANMachine is one machine that answered a network scan, and whether anyone looks after it.
type LANMachine struct {
	Host     string `json:"host"`
	Enrolled bool   `json:"enrolled"`
	DeviceID string `json:"device_id,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

// ScanDiff highlights newly introduced and resolved exposures between two scans of the same target.
type ScanDiff struct {
	Target           string              `json:"target"`
	ScanType         string              `json:"scan_type"`
	LatestRunID      string              `json:"latest_run_id"`
	PreviousRunID    string              `json:"previous_run_id"`
	NewFindings      []store.ScanFinding `json:"new_findings"`
	ResolvedFindings []store.ScanFinding `json:"resolved_findings"`
	UnchangedCount   int                 `json:"unchanged_count"`
}

// Machines lists what answered a network scan, with the machines nobody has enrolled first.
func Machines(run *store.ScanRun, devices []store.Device) []LANMachine {
	// Two sites can use the same addresses, and then it could be any of them.
	byIP := make(map[string][]*store.Device, len(devices))
	for i := range devices {
		if ip := strings.TrimSpace(devices[i].IPAddress); ip != "" {
			byIP[ip] = append(byIP[ip], &devices[i])
		}
	}
	out := []LANMachine{}
	for _, f := range run.Findings {
		if f.Host == "" || slices.ContainsFunc(out, func(m LANMachine) bool { return m.Host == f.Host }) {
			continue
		}
		m := LANMachine{Host: f.Host}
		if same := byIP[f.Host]; len(same) > 0 {
			names := []string{}
			for _, d := range same {
				names = append(names, d.Hostname)
			}
			slices.Sort(names)
			m.Enrolled, m.Hostname = true, strings.Join(slices.Compact(names), " or ")
			if len(same) == 1 {
				m.DeviceID = same[0].ID
			}
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b LANMachine) int {
		if a.Enrolled != b.Enrolled {
			if b.Enrolled {
				return -1
			}
			return 1
		}
		ipA, _ := netip.ParseAddr(a.Host)
		ipB, _ := netip.ParseAddr(b.Host)
		return cmp.Or(ipA.Compare(ipB), cmp.Compare(a.Host, b.Host))
	})
	return out
}

// ComputeScanDiff calculates exposure drift between two consecutive scan runs on the same target.
func ComputeScanDiff(latest, previous *store.ScanRun) *ScanDiff {
	if latest == nil || previous == nil {
		return nil
	}
	known := func(findings []store.ScanFinding) map[string]bool {
		seen := make(map[string]bool, len(findings))
		for _, f := range findings {
			seen[findingFingerprint(f)] = true
		}
		return seen
	}
	before, after := known(previous.Findings), known(latest.Findings)
	diff := &ScanDiff{
		Target: latest.Target, ScanType: latest.ScanType, LatestRunID: latest.ID, PreviousRunID: previous.ID,
		NewFindings: []store.ScanFinding{}, ResolvedFindings: []store.ScanFinding{},
	}
	for _, f := range latest.Findings {
		if before[findingFingerprint(f)] {
			diff.UnchangedCount++
		} else {
			diff.NewFindings = append(diff.NewFindings, f)
		}
	}
	for _, f := range previous.Findings {
		if !after[findingFingerprint(f)] {
			diff.ResolvedFindings = append(diff.ResolvedFindings, f)
		}
	}
	return diff
}

func findingFingerprint(f store.ScanFinding) string {
	return fmt.Sprintf("%s|%s|%d|%s", strings.ToLower(f.Category), strings.ToLower(f.Host), f.Port, strings.ToLower(f.Title))
}
