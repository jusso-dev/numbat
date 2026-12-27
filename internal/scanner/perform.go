package scanner

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
)

// notChecked is the summary entry that lists the categories a scan could not check.
const notChecked = "not_checked"

// Request asks for one scan.
type Request struct {
	Kind      string // external, lan or owasp
	Target    string
	Collector string
	SkipDNS   bool
}

// Perform runs a scan, compares it with the last one of the same target, and saves it.
func Perform(ctx context.Context, st *store.Store, req Request) (*store.ScanRun, *ScanDiff, error) {
	var run *store.ScanRun
	var err error
	switch req.Kind {
	case "external":
		run, err = RunExternalScan(ctx, ExternalOptions{Target: req.Target, CollectorName: req.Collector, SkipDNS: req.SkipDNS})
	case "lan":
		run, err = RunLANScan(ctx, LANOptions{TargetCIDR: req.Target, CollectorName: req.Collector})
	case "owasp":
		run, err = RunWebScan(ctx, WebOptions{TargetURL: req.Target, CollectorName: req.Collector})
	default:
		return nil, nil, fmt.Errorf("there is no %q scan", req.Kind)
	}
	if err != nil {
		return nil, nil, err
	}
	diff, err := Save(ctx, st, run)
	return run, diff, err
}

// Save stores a finished scan and says what changed. Anything it could not check keeps the results of the scan
// before it, because a lookup that failed is no reason to believe a problem has gone.
func Save(ctx context.Context, st *store.Store, run *store.ScanRun) (*ScanDiff, error) {
	latest, err := st.LatestScanRuns(ctx)
	if err != nil {
		return nil, err
	}
	var previous *store.ScanRun
	if i := slices.IndexFunc(latest, func(r store.ScanRun) bool {
		return r.ScanType == run.ScanType && strings.EqualFold(r.Target, run.Target)
	}); i >= 0 {
		previous = &latest[i]
		keepUnchecked(run, previous)
	}
	if err := st.SaveScanRun(ctx, run); err != nil {
		return nil, err
	}
	return ComputeScanDiff(run, previous), nil
}

func keepUnchecked(run, previous *store.ScanRun) {
	missed, _ := run.Summary[notChecked].([]string)
	for _, f := range previous.Findings {
		if !slices.Contains(missed, f.Category) {
			continue
		}
		f.ID = ""
		if f.Metadata == nil {
			f.Metadata = map[string]any{}
		}
		if f.Metadata["last_seen"] == nil {
			f.Metadata["last_seen"] = previous.CompletedAt
		}
		run.Findings = append(run.Findings, f)
	}
}
