package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestFindingsArePagedAndSearched(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, host := range []string{"WS-01", "SRV_02"} {
		if err := st.UpsertDevice(ctx, &Device{ID: host, Hostname: host, OS: "windows", LastSeenAt: time.Now()}, ""); err != nil {
			t.Fatal(err)
		}
		var list []VulnFinding
		for i := range 30 {
			list = append(list, VulnFinding{CVEID: fmt.Sprintf("CVE-2026-%04d", i), SoftwareName: "100% Reader", RealRiskScore: float64(i), RiskTier: "high", InKEV: i%10 == 0, Status: "open", FirstDetectedAt: time.Now()})
		}
		if err := st.SaveDeviceFindings(ctx, host, list); err != nil {
			t.Fatal(err)
		}
	}
	find := func(f FindingFilter) ([]VulnFinding, int) {
		t.Helper()
		list, total, err := st.FindVulnFindings(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return list, total
	}
	first, total := find(FindingFilter{Status: "open", Limit: 25})
	second, _ := find(FindingFilter{Status: "open", Limit: 25, Offset: 25})
	if total != 60 || len(first) != 25 || first[0].RealRiskScore != 29 {
		t.Fatalf("got %d of %d", len(first), total)
	}
	seen := map[string]bool{}
	for _, f := range append(first, second...) {
		if seen[f.ID] {
			t.Fatal("a finding is on two pages")
		}
		seen[f.ID] = true
	}
	for name, c := range map[string]struct {
		f    FindingFilter
		want int
	}{
		"endpoint":              {FindingFilter{Text: "ws-01"}, 30},
		"CVE":                   {FindingFilter{Text: "2026-0007"}, 2},
		"a percent sign":        {FindingFilter{Text: "100%"}, 60},
		"not a wildcard":        {FindingFilter{Text: "1%Reader"}, 0},
		"an underscore":         {FindingFilter{Text: "SRV_"}, 30},
		"not a wildcard either": {FindingFilter{Text: "WS_01"}, 0},
		"these CVEs":            {FindingFilter{CVEs: []string{"CVE-2026-0001"}}, 2},
		"no CVEs":               {FindingFilter{CVEs: []string{}}, 0},
		"known exploited":       {FindingFilter{KEVOnly: true, DeviceID: "WS-01"}, 3},
	} {
		if _, got := find(c.f); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
