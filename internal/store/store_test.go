package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestStoreSeedAndCoreOperations(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer st.Close()

	seeded, err := st.SeedDemoEstate(ctx)
	if err != nil || !seeded {
		t.Fatalf("SeedDemoEstate failed: seeded=%v err=%v", seeded, err)
	}

	// Second call should be idempotent.
	seeded2, err := st.SeedDemoEstate(ctx)
	if err != nil || seeded2 {
		t.Fatalf("SeedDemoEstate should be idempotent: seeded=%v err=%v", seeded2, err)
	}

	devices, err := st.ListDevices(ctx, true)
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if len(devices) != 8 {
		t.Fatalf("expected 8 seeded devices, got %d", len(devices))
	}

	// Enrolment token create & validate.
	tok, plaintext, err := st.CreateEnrolmentToken(ctx, "Test Intune Token", protocol.RingCanary, true, time.Hour, "admin@test")
	if err != nil {
		t.Fatalf("CreateEnrolmentToken: %v", err)
	}
	validated, err := st.ValidateEnrolmentToken(ctx, plaintext)
	if err != nil {
		t.Fatalf("ValidateEnrolmentToken: %v", err)
	}
	if validated.ID != tok.ID || validated.UsesCount != 1 {
		t.Fatalf("unexpected validated token state: %+v", validated)
	}

	// Signing key persistence.
	kp1, err := st.EnsureSigningKeyPair(ctx)
	if err != nil {
		t.Fatalf("EnsureSigningKeyPair 1: %v", err)
	}
	kp2, err := st.EnsureSigningKeyPair(ctx)
	if err != nil {
		t.Fatalf("EnsureSigningKeyPair 2: %v", err)
	}
	if kp1.PublicKeyBase64() != kp2.PublicKeyBase64() {
		t.Fatal("signing key pair should persist across calls")
	}

	// Scan runs persisted.
	runs, err := st.ListScanRuns(ctx, "")
	if err != nil || len(runs) != 5 {
		t.Fatalf("expected 5 seeded scan runs, got %d (err=%v)", len(runs), err)
	}

	// Attack Path owner & SLA assignments CRUD + overdue detection.
	overdueAssign := &AttackPathAssignment{
		PathID:     "AP-TEST-OVERDUE",
		OwnerEmail: "david.patel@southerncross.gov.au",
		Status:     "remediating",
		DueAt:      time.Now().UTC().Add(-2 * time.Hour),
		Notes:      "SECOPS-401",
		UpdatedBy:  "claire.henderson@southerncross.gov.au",
	}
	if err := st.UpsertAttackPathAssignment(ctx, overdueAssign); err != nil {
		t.Fatalf("UpsertAttackPathAssignment: %v", err)
	}
	list, err := st.ListAttackPathAssignments(ctx)
	if err != nil || len(list) != 1 || !list[0].Overdue || list[0].OwnerEmail != "david.patel@southerncross.gov.au" {
		t.Fatalf("expected 1 overdue assignment, got %+v err=%v", list, err)
	}
	if err := st.DeleteAttackPathAssignment(ctx, "AP-TEST-OVERDUE"); err != nil {
		t.Fatalf("DeleteAttackPathAssignment: %v", err)
	}
}

func TestOldHistoryIsRemovedButNotTheAuditLog(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)
	oldTime := now.Add(-120 * 24 * time.Hour)
	recentTime := now.Add(-5 * 24 * time.Hour)

	// Insert two scans for the same target (one old, one recent) + one old-only target (must stay as baseline).
	_ = st.SaveScanRun(ctx, &ScanRun{
		ID:          "scan-old-dup",
		ScanType:    "external",
		Target:      "portal.example.gov.au",
		StartedAt:   oldTime,
		CompletedAt: oldTime,
	})
	_ = st.SaveScanRun(ctx, &ScanRun{
		ID:          "scan-recent",
		ScanType:    "external",
		Target:      "portal.example.gov.au",
		StartedAt:   recentTime,
		CompletedAt: recentTime,
	})
	_ = st.SaveScanRun(ctx, &ScanRun{
		ID:          "scan-old-only-baseline",
		ScanType:    "owasp",
		Target:      "legacy.example.gov.au",
		StartedAt:   oldTime,
		CompletedAt: oldTime,
	})

	// Insert 3 old attack path scans -> 1 should be pruned while 2 newest baselines stay intact.
	for i := 0; i < 3; i++ {
		_ = st.SaveAttackPathScan(ctx, &AttackPathScanRecord{
			TriggeredBy: "scheduler",
			Targets:     []string{"estate"},
			TotalPaths:  10,
			CreatedAt:   oldTime.Add(time.Duration(i) * time.Hour),
		})
	}

	// Insert an old alert event.
	_ = st.CreateAlertEvent(ctx, &AlertEvent{
		ID:        "evt-old-1",
		Provider:  "teams",
		EventType: "sla.48h_breach",
		Severity:  "high",
		Title:     "Historical SLA breach",
		Summary:   "Old event",
		CreatedAt: oldTime,
	})

	// Insert a raw audit_log row older than retention to prove PruneOldHistory NEVER touches audit_log.
	_, err = st.DB().ExecContext(ctx, `
		INSERT INTO audit_log (seq, id, timestamp, actor_id, actor_email, actor_role, action, resource_type, resource_id, outcome, prev_hash, entry_hash)
		VALUES (1, 'aud-old', ?, 'u1', 'admin@test', 'admin', 'tenant.init', 'tenant', 't1', 'success', '0000', 'abcd')
	`, oldTime.Format(time.RFC3339))
	if err != nil {
		t.Fatalf("seed audit_log row: %v", err)
	}

	res, err := st.PruneOldHistory(ctx, 90, now)
	if err != nil {
		t.Fatalf("PruneOldHistory failed: %v", err)
	}
	if res.ScanRunsDeleted != 1 {
		t.Fatalf("expected exactly 1 old duplicate scan run deleted (preserving baseline), got %+v", res)
	}
	if res.AttackPathScansDeleted != 1 {
		t.Fatalf("expected 1 old attack path scan deleted (preserving 2 newest), got %+v", res)
	}
	if res.AlertEventsDeleted != 1 {
		t.Fatalf("expected 1 old alert event deleted, got %+v", res)
	}

	stats, err := st.GetDatabaseStats(ctx)
	if err != nil || stats.AuditEntries != 1 || stats.ScanRuns != 2 || stats.AttackPathScans != 2 {
		t.Fatalf("unexpected database stats after prune: %+v err=%v", stats, err)
	}
}

func TestPostureHistoryKeepsMovingAndForgetsTheCompliancePercentage(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "numbat.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// A database from an earlier version still has the column.
	if _, err := st.db.Exec(`ALTER TABLE posture_snapshots ADD COLUMN compliance_pct INTEGER NOT NULL DEFAULT 0`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for day := range 40 {
		if err := st.SavePostureSnapshot(ctx, PostureSnapshot{ID: fmt.Sprint("day-", day), Label: "x", RecordedAt: start.AddDate(0, 0, day), OpenFindings: day}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.ListPostureSnapshots(ctx, 30)
	if err != nil || len(got) != 30 || got[0].OpenFindings != 10 || got[29].OpenFindings != 39 {
		t.Fatalf("want the latest 30 days, oldest first, got %d from %+v (%v)", len(got), got, err)
	}
}
