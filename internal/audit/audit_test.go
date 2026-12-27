package audit

import (
	"bytes"
	"context"
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func setupAuditDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
		CREATE TABLE audit_log (
			seq INTEGER PRIMARY KEY,
			id TEXT NOT NULL UNIQUE,
			timestamp TEXT NOT NULL,
			actor_id TEXT NOT NULL,
			actor_email TEXT NOT NULL,
			actor_role TEXT NOT NULL,
			action TEXT NOT NULL,
			resource_type TEXT NOT NULL,
			resource_id TEXT NOT NULL,
			outcome TEXT NOT NULL,
			ip_address TEXT NOT NULL DEFAULT '',
			details_json TEXT NOT NULL DEFAULT '{}',
			prev_hash TEXT NOT NULL,
			entry_hash TEXT NOT NULL,
			hash_version INTEGER NOT NULL DEFAULT 1
		);
		CREATE TABLE audit_seals (
			seq INTEGER PRIMARY KEY, entry_hash TEXT NOT NULL, sealed_at TEXT NOT NULL, key_id TEXT NOT NULL, mac TEXT NOT NULL
		);
	`)
	if err != nil {
		t.Fatalf("create audit_log table: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestAuditHashChainAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	db := setupAuditDB(t)
	logger := NewLogger(db)

	e1, err := logger.Record(ctx, RecordInput{
		ActorID:      "u-1",
		ActorEmail:   "admin@southerncross.gov.au",
		ActorRole:    "admin",
		Action:       "heal.job.approved",
		ResourceType: "heal_job",
		ResourceID:   "job-100",
		Outcome:      "success",
		Details:      map[string]any{"ring": "canary"},
	})
	if err != nil {
		t.Fatalf("record e1: %v", err)
	}
	if e1.PrevHash != GenesisHash {
		t.Fatalf("expected genesis prev hash, got %s", e1.PrevHash)
	}

	e2, err := logger.Record(ctx, RecordInput{
		ActorID:      "u-2",
		ActorEmail:   "operator@southerncross.gov.au",
		ActorRole:    "operator",
		Action:       "scan.external.completed",
		ResourceType: "scan_run",
		ResourceID:   "scan-42",
		Outcome:      "success",
		Details:      map[string]any{"target": "portal.southerncross.gov.au"},
	})
	if err != nil {
		t.Fatalf("record e2: %v", err)
	}
	if e2.PrevHash != e1.EntryHash {
		t.Fatalf("expected chained hash %s, got %s", e1.EntryHash, e2.PrevHash)
	}

	_, err = logger.Record(ctx, RecordInput{
		ActorID:      "u-1",
		ActorEmail:   "admin@southerncross.gov.au",
		ActorRole:    "admin",
		Action:       "policy.updated",
		ResourceType: "policy",
		ResourceID:   "pol-1",
		Outcome:      "success",
	})
	if err != nil {
		t.Fatalf("record e3: %v", err)
	}

	vr, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !vr.Valid || vr.CheckedEntries != 3 || vr.LatestSeq != 3 {
		t.Fatalf("expected valid 3-entry chain, got %+v", vr)
	}

	// CSV export check.
	entries, total, err := logger.List(ctx, Filter{Limit: 10})
	if err != nil || total != 3 || len(entries) != 3 {
		t.Fatalf("list audit failed: total=%d len=%d err=%v", total, len(entries), err)
	}
	export := func(format string) string {
		var buf bytes.Buffer
		if err := logger.Export(ctx, &buf, format, Filter{}); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	if got := export("csv"); !strings.Contains(got, "heal.job.approved") {
		t.Fatalf("csv export missing expected entry: %s", got)
	}
	if got := export("jsonl"); strings.Count(got, "\n") != 3 {
		t.Fatalf("jsonl export failed: %s", got)
	}
	if got := export("cef"); !strings.Contains(got, "CEF:0|Numbat|Numbat|1.0|heal.job.approved|") || !strings.Contains(got, "cs2Label=EntryHash") {
		t.Fatalf("cef export missing expected Sentinel CEF fields: %s", got)
	}

	// Tamper with entry 2 in the database directly.
	if _, err := db.Exec(`UPDATE audit_log SET outcome = 'failure' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper row: %v", err)
	}
	vr, err = logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("verify tampered chain: %v", err)
	}
	if vr.Valid || vr.FirstCorruptedSeq != 2 {
		t.Fatalf("expected tamper detection at seq 2, got %+v", vr)
	}
}

func TestExportCSVFormulaSanitisation(t *testing.T) {
	var raw bytes.Buffer
	err := writeCSV(&raw, []Entry{
		{
			Seq:          1,
			ID:           "aud-1",
			ActorEmail:   "=cmd@example.au",
			ActorRole:    "admin",
			Action:       "+test.action",
			ResourceType: "@resource",
			ResourceID:   "-res-1",
			Outcome:      "success",
			DetailsJSON:  "=HYPERLINK(\"http://bad\")",
		},
	}, true)
	if err != nil {
		t.Fatalf("ExportCSV: %v", err)
	}
	text := raw.String()
	for _, want := range []string{"'=cmd@example.au", "'+test.action", "'@resource", "'-res-1", "'=HYPERLINK"} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected sanitised audit CSV cell %q, got:\n%s", want, text)
		}
	}
}

func TestRenderIntegrityCertificateValidAndTampered(t *testing.T) {
	ctx := context.Background()
	db := setupAuditDB(t)
	logger := NewLogger(db)

	_, err := logger.Record(ctx, RecordInput{
		ActorID:      "u-1",
		ActorEmail:   "david@southerncross.gov.au",
		ActorRole:    "approver",
		Action:       "heal.job.approved",
		ResourceType: "heal_job",
		ResourceID:   "job-77",
		Outcome:      "success",
	})
	if err != nil {
		t.Fatalf("record: %v", err)
	}

	vr, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	summary, err := logger.Summarise(ctx, Filter{})
	if err != nil {
		t.Fatalf("summarise: %v", err)
	}

	cert := string(RenderIntegrityCertificate("Southern Cross Civic Services", vr, summary))
	for _, want := range []string{
		"Southern Cross Civic Services",
		"VALID. All 1 entries",
		"The log is not sealed",
		"`heal_job`",
		"SHA-256 of the text above this line:",
	} {
		if !strings.Contains(cert, want) {
			t.Fatalf("expected certificate to contain %q, got:\n%s", want, cert)
		}
	}
	if strings.Contains(cert, "\u2014") {
		t.Fatal("audit integrity certificate must not contain em dashes")
	}

	tamperedVR := *vr
	tamperedVR.Valid = false
	tamperedVR.FirstCorruptedSeq = 1
	tamperedVR.FailureReason = "tampered content detected at seq 1"
	badCert := string(RenderIntegrityCertificate("Southern Cross Civic Services", &tamperedVR, summary))
	if !strings.Contains(badCert, "FAILED at entry 1. Tampered content") {
		t.Fatalf("expected failure banner on tampered certificate, got:\n%s", badCert)
	}
}
