package attackpath

import (
	"testing"

	"github.com/jusso-dev/numbat/internal/store"
)

func TestBuildHostExposureLeaderboard(t *testing.T) {
	if got := BuildHostExposureLeaderboard(nil, nil, nil); len(got) != 0 {
		t.Fatalf("expected empty leaderboard for nil paths, got %+v", got)
	}

	devices := []store.Device{
		{ID: "dev-exec-1", Hostname: "SYD-EXEC-LT04", OS: "windows", InternetFacing: false},
		{ID: "dev-edge-1", Hostname: "CBR-EDGE-IIS01", OS: "windows", InternetFacing: true},
	}
	chokes := []ChokePoint{
		{ID: "cp-bitlocker", Title: "Enable BitLocker on SYD-EXEC-LT04", PathsBroken: 2},
		{ID: "cp-openssl", Title: "Patch OpenSSL on CBR-EDGE-IIS01", PathsBroken: 1},
	}
	paths := []DiscoveredPath{
		{
			ID:            "AP-1",
			Severity:      "critical",
			RiskScore:     96,
			EntryVector:   "endpoint",
			CrownJewel:    "Executive Credentials",
			AffectedHosts: []string{"SYD-EXEC-LT04"},
			ChokePointIDs: []string{"cp-bitlocker"},
		},
		{
			ID:            "AP-2",
			Severity:      "critical",
			RiskScore:     91,
			EntryVector:   "email",
			CrownJewel:    "Corporate Active Directory",
			AffectedHosts: []string{"syd-exec-lt04", "CBR-EDGE-IIS01"},
			ChokePointIDs: []string{"cp-bitlocker", "cp-openssl"},
		},
	}

	board := BuildHostExposureLeaderboard(paths, chokes, devices)
	if len(board) != 2 {
		t.Fatalf("expected 2 ranked bridge hosts, got %d", len(board))
	}
	top := board[0]
	if top.Hostname != "SYD-EXEC-LT04" || top.DeviceID != "dev-exec-1" || top.TotalPaths != 2 || top.CriticalPaths != 2 {
		t.Fatalf("unexpected top bridge host: %+v", top)
	}
	if top.TopChokePointID != "cp-bitlocker" || len(top.EntryVectors) != 2 || len(top.CrownJewels) != 2 {
		t.Fatalf("expected cp-bitlocker and 2 vectors/crown jewels, got %+v", top)
	}
	if !board[1].InternetFacing || board[1].DeviceID != "dev-edge-1" {
		t.Fatalf("expected internet-facing metadata on second host, got %+v", board[1])
	}
}
