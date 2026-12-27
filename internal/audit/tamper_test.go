package audit

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
)

func fill(t *testing.T, l *Logger, n int) {
	t.Helper()
	for i := range n {
		if _, err := l.Record(context.Background(), RecordInput{Action: "scan.run", ResourceType: "scan", ResourceID: fmt.Sprint(i), Details: map[string]any{"n": i}}); err != nil {
			t.Fatal(err)
		}
	}
}

func verify(t *testing.T, l *Logger) *VerificationResult {
	t.Helper()
	res, err := l.VerifyChain(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func exec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatal(err)
	}
}

// rewrite recomputes every hash, as an attacker with the database and this source code could.
func rewrite(t *testing.T, db *sql.DB) {
	t.Helper()
	l := NewLogger(db)
	entries, err := l.query(context.Background(), "ORDER BY seq")
	if err != nil {
		t.Fatal(err)
	}
	prev := GenesisHash
	for i := range entries {
		e := &entries[i]
		e.PrevHash = prev
		e.EntryHash = hashV2(e, e.Timestamp.Format(time.RFC3339Nano))
		exec(t, db, `UPDATE audit_log SET prev_hash = ?, entry_hash = ?, hash_version = 2 WHERE seq = ?`, e.PrevHash, e.EntryHash, e.Seq)
		prev = e.EntryHash
	}
}

func TestSealsExposeARewrittenOrShortenedLog(t *testing.T) {
	ctx := context.Background()
	for name, attack := range map[string]func(*sql.DB){
		"rewrote history": func(db *sql.DB) {
			exec(t, db, `UPDATE audit_log SET outcome = 'failure' WHERE seq = 3`)
			rewrite(t, db)
		},
		"deleted the newest entries": func(db *sql.DB) { exec(t, db, `DELETE FROM audit_log WHERE seq > 5`) },
		"deleted everything":         func(db *sql.DB) { exec(t, db, `DELETE FROM audit_log`) },
		"forged a seal": func(db *sql.DB) {
			exec(t, db, `UPDATE audit_log SET outcome = 'failure' WHERE seq = 3`)
			rewrite(t, db)
			exec(t, db, `UPDATE audit_seals SET entry_hash = (SELECT entry_hash FROM audit_log WHERE audit_log.seq = audit_seals.seq)`)
		},
	} {
		db := setupAuditDB(t)
		l := NewLogger(db)
		l.SetSealSecret("a secret kept outside the database", "")
		fill(t, l, 10)
		if err := l.Seal(ctx, verify(t, l)); err != nil {
			t.Fatal(err)
		}
		if res := verify(t, l); !res.Valid || res.SealedTo != 10 {
			t.Fatalf("%s: before the attack: %+v", name, res)
		}
		attack(db)
		// A new process has no memory of what was written, so only the seals can tell.
		restarted := NewLogger(db)
		restarted.SetSealSecret("a secret kept outside the database", "")
		if res := verify(t, restarted); res.Valid {
			t.Errorf("%s: not noticed", name)
		}
	}
}

func TestSealsMadeWithAnEarlierSecretAreReportedNotFailed(t *testing.T) {
	db := setupAuditDB(t)
	l := NewLogger(db)
	l.SetSealSecret("old", "")
	fill(t, l, 3)
	if err := l.Seal(context.Background(), verify(t, l)); err != nil {
		t.Fatal(err)
	}
	l = NewLogger(db)
	l.SetSealSecret("new", "")
	if res := verify(t, l); !res.Valid || res.UncheckedSeals != 1 || res.SealedTo != 0 {
		t.Fatalf("got %+v", res)
	}
	l.SetSealSecret("new", "old")
	if res := verify(t, l); !res.Valid || res.UncheckedSeals != 0 || res.SealedTo != 3 {
		t.Fatalf("with the previous secret: %+v", res)
	}
}

func TestDeletionWhileRunningStaysOnTheRecord(t *testing.T) {
	db := setupAuditDB(t)
	l := NewLogger(db)
	fill(t, l, 5)
	exec(t, db, `DELETE FROM audit_log WHERE seq > 3`)
	if res := verify(t, l); res.Valid {
		t.Fatal("deleted entries were not noticed")
	}
	// Carrying on must not paper over the gap.
	fill(t, l, 4)
	if res := verify(t, l); res.Valid {
		t.Fatal("new entries hid the deletion")
	}
	entries, _, err := l.List(context.Background(), Filter{Action: "audit.log.altered"})
	if err != nil || len(entries) != 1 || entries[0].Seq != 4 {
		t.Fatalf("the alteration was not recorded: %+v %v", entries, err)
	}
}

func TestStatusChecksNewEntriesAndRemembersFailures(t *testing.T) {
	ctx, db := context.Background(), setupAuditDB(t)
	l := NewLogger(db)
	fill(t, l, 3)
	status := func() *VerificationResult {
		t.Helper()
		res, err := l.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := status(); !res.Valid || res.CheckedEntries != 3 {
		t.Fatalf("got %+v", res)
	}
	fill(t, l, 2)
	if res := status(); !res.Valid || res.CheckedEntries != 5 || res.LatestSeq != 5 {
		t.Fatalf("got %+v", res)
	}
	exec(t, db, `UPDATE audit_log SET outcome = 'x' WHERE seq = 5`)
	fill(t, l, 1)
	if l.checked = time.Now().Add(-time.Hour); status().Valid {
		t.Fatal("a changed entry was not noticed")
	}
	if status().Valid {
		t.Fatal("the failure was forgotten")
	}
}

func TestEntriesFromEarlierVersionsStillVerify(t *testing.T) {
	db := setupAuditDB(t)
	e := Entry{Seq: 1, ID: "old", ActorID: "a", ActorEmail: "a@example.gov.au", ActorRole: "admin", Action: "x", ResourceType: "y", ResourceID: "z", Outcome: "success", DetailsJSON: "{}", PrevHash: GenesisHash}
	exec(t, db, `INSERT INTO audit_log (seq, id, timestamp, actor_id, actor_email, actor_role, action, resource_type, resource_id, outcome, details_json, prev_hash, entry_hash)
		VALUES (1, 'old', '2026-01-01T00:00:00Z', 'a', 'a@example.gov.au', 'admin', 'x', 'y', 'z', 'success', '{}', ?, ?)`, GenesisHash, hashV1(&e, "2026-01-01T00:00:00Z"))
	l := NewLogger(db)
	fill(t, l, 2)
	if res := verify(t, l); !res.Valid || res.CheckedEntries != 3 {
		t.Fatalf("got %+v", res)
	}
	// The older hash ignores the ID and field boundaries, so new entries cannot fall back to it.
	exec(t, db, `UPDATE audit_log SET hash_version = 1 WHERE seq = 3`)
	if verify(t, l).Valid {
		t.Fatal("a new entry was allowed to use the older hash")
	}
}

func TestHashCoversEveryFieldAndItsBoundaries(t *testing.T) {
	base := Entry{Seq: 1, ID: "i", ActorID: "a", ActorEmail: "b", ActorRole: "c", Action: "d", ResourceType: "e", ResourceID: "f", Outcome: "g", IPAddress: "h", DetailsJSON: "{}"}
	moved := base
	moved.Action, moved.ResourceType = "d|e", ""
	joined := base
	joined.Action, joined.ResourceType = "d", "e|"
	seen := map[string]string{hashV2(&base, "t"): "base", hashV2(&moved, "t"): "moved", hashV2(&joined, "t"): "joined"}
	renamed := base
	renamed.ID = "j"
	seen[hashV2(&renamed, "t")] = "renamed"
	if len(seen) != 4 {
		t.Fatal("two different entries share a hash")
	}
}

func TestExportIncludesEveryEntry(t *testing.T) {
	l := NewLogger(setupAuditDB(t))
	const n = pageSize + 50
	fill(t, l, n)
	for format, want := range map[string]int{"csv": n + 1, "jsonl": n, "cef": n} {
		var buf bytes.Buffer
		if err := l.Export(context.Background(), &buf, format, Filter{}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(buf.String(), "\n"); got != want {
			t.Errorf("%s: %d lines, want %d", format, got, want)
		}
	}
	if err := l.Export(context.Background(), &bytes.Buffer{}, "xml", Filter{}); err == nil {
		t.Error("an unknown format was accepted")
	}
}
