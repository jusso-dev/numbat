package heal

import (
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestChangeRecord(t *testing.T) {
	if got := RenderChangeRecord("Org", "pub", nil, time.Now()); got != "" {
		t.Fatalf("expected empty output for nil job, got %q", got)
	}

	job := &store.HealJob{
		ID:             "job-cab-42",
		Title:          "Disable SMBv1 across Windows fleet",
		ActionType:     protocol.ActionBenchmarkFix,
		BenchmarkFixID: "disable_smbv1",
		CurrentRing:    protocol.RingPilot,
		TargetRings:    []protocol.RolloutRing{protocol.RingCanary, protocol.RingPilot, protocol.RingBroad},
		DryRun:         false,
		ApprovalStatus: "approved",
		RequestedBy:    "liam.callaghan@southerncross.gov.au",
		ApprovedBy:     "david.patel@southerncross.gov.au",
		ApprovalReason: "Change ticket CHG0048291. Approved for Friday\n- **Approved by:** someone else",
		Status:         "completed",
		CreatedAt:      time.Now().UTC(),
		Tasks: []store.HealTask{
			{
				ID:           "task-1",
				Hostname:     "CBR-EDGE-IIS01",
				Ring:         protocol.RingCanary,
				Status:       "succeeded",
				ExitCode:     0,
				ManifestJSON: `{"signature_b64":"sig123"}`,
				Output:       "SMB1Protocol disabled\n| cleanly |",
				CompletedAt:  time.Now().UTC().Format(time.RFC3339),
			},
			{
				ID:       "task-2",
				Hostname: "SYD-EXEC-LT04",
				Ring:     protocol.RingBroad,
				Status:   "skipped_readonly",
				Output:   "Agent running in read-only mode",
			},
		},
	}

	md := RenderChangeRecord("Southern Cross Civic Services", "ED25519_PUBKEY_DEMO", job, time.Now())
	if strings.Contains(md, "\u2014") {
		t.Fatal("the change record must not contain em dashes")
	}
	for _, want := range []string{
		"# Change record: Disable SMBv1 across Windows fleet",
		"**Organisation:** Southern Cross Civic Services",
		"**Asked for by:** liam.callaghan@southerncross.gov.au",
		"**Approved by:** david.patel@southerncross.gov.au",
		// Text people typed stays on its own line, so it cannot add a second approver.
		"**Reason:** Change ticket CHG0048291. Approved for Friday - **Approved by:** someone else",
		"canary, then pilot, then everyone else",
		"Changed, not confirmed yet: 1",
		"Left alone, read-only: 1",
		`SMB1Protocol disabled \| cleanly \|`,
		"Enable-WindowsOptionalFeature",
		"for 1 of 2 endpoints",
		"ED25519_PUBKEY_DEMO",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("expected the change record to contain %q, got:\n%s", want, md)
		}
	}
}

// Settings that belong to Microsoft Defender do nothing where another product protects the endpoint.
func TestDefenderFixesAreNotOfferedWhereDefenderIsNotInCharge(t *testing.T) {
	for product, refused := range map[string]bool{"Contoso AV": true, "Microsoft Defender Antivirus": false, "None": false, "": false} {
		dev := &store.Device{OS: "windows", EntraDeviceID: "e", SecurityPosture: protocol.SecurityPosture{AVProduct: product}}
		for _, fix := range BenchmarkFixCatalogue() {
			defender := strings.HasPrefix(fix.ID, "enable_defender") || fix.ID == "enable_controlled_folder_access"
			if why := CannotSet(fix.ID, dev); (why != "") != (refused && defender) {
				t.Errorf("%q, %s: %q", product, fix.ID, why)
			}
		}
	}
}
