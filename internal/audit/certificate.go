package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Summary describes a set of audit entries for the integrity certificate.
type Summary struct {
	Entries    int
	Categories []CategoryCount // busiest first
	Recent     []Entry         // the newest 20
}

// CategoryCount is how many entries concern one type of resource.
type CategoryCount struct {
	ResourceType string
	Total        int
	Succeeded    int
}

// Summarise counts every matching entry.
func (l *Logger) Summarise(ctx context.Context, f Filter) (*Summary, error) {
	s := &Summary{}
	f.Limit, f.Offset = 20, 0
	var err error
	if s.Recent, s.Entries, err = l.List(ctx, f); err != nil {
		return nil, err
	}
	where, args := f.where()
	rows, err := l.db.QueryContext(ctx, `SELECT resource_type, COUNT(*), COALESCE(SUM(outcome = 'success'), 0) FROM audit_log WHERE `+where+
		` GROUP BY resource_type ORDER BY 2 DESC, 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("summarise audit log: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c CategoryCount
		if err := rows.Scan(&c.ResourceType, &c.Total, &c.Succeeded); err != nil {
			return nil, err
		}
		s.Categories = append(s.Categories, c)
	}
	return s, rows.Err()
}

// RenderIntegrityCertificate writes a report of what was checked, for auditors. It is a statement by this
// server, not independent proof. The hash at the end only shows that the file itself was not changed.
func RenderIntegrityCertificate(orgName string, vr *VerificationResult, s *Summary) []byte {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	utc := func(t time.Time) string { return t.UTC().Format("2 January 2006 at 15:04 UTC") }
	cell := func(v string) string { return strings.NewReplacer("|", "/", "\n", " ", "\r", " ").Replace(v) }

	line("# Audit log integrity report\n")
	if org := strings.TrimSpace(orgName); org != "" {
		line("- **Organisation:** %s", org)
	}
	line("- **Checked:** %s", utc(vr.VerifiedAt))
	if vr.Valid {
		line("- **Result:** VALID. All %d entries are present and unchanged.", vr.CheckedEntries)
	} else {
		line("- **Result:** FAILED at entry %d. %s.", vr.FirstCorruptedSeq, strings.ToUpper(vr.FailureReason[:1])+vr.FailureReason[1:])
	}
	line("- **Newest entry:** %d, with hash `%s`", vr.LatestSeq, vr.LatestHash)
	if vr.SealedTo > 0 {
		line("- **Sealed:** up to entry %d on %s. Sealing began on %s.", vr.SealedTo, utc(vr.SealedAt), utc(vr.SealedSince))
	} else {
		line("- **Sealed:** no")
	}
	if vr.UncheckedSeals > 0 {
		line("- **Older seals:** %d were made with an earlier secret and could not be checked", vr.UncheckedSeals)
	}

	line("\n## What this shows\n")
	line("Every entry contains the SHA-256 hash of the entry before it, so changing, adding or removing one breaks every hash that follows.\n")
	if vr.SealedTo > 0 {
		line("Seals are made with a secret that is not in the database. Someone with only the database cannot rewrite the entries up to the newest seal without being found out. Compare the newest hash above with the seals in the server's own log to confirm this independently.")
	} else {
		line("The log is not sealed. A person with full control of the database could have rewritten all of it. Compare the hash above with an earlier export or your SIEM to rule that out.")
	}

	line("\n## Activity\n")
	line("Entries in the scope of this report: %d.\n", s.Entries)
	if len(s.Categories) > 0 {
		line("| Type | Entries | Succeeded | Refused or failed |\n| --- | ---: | ---: | ---: |")
		for _, c := range s.Categories {
			line("| `%s` | %d | %d | %d |", cell(c.ResourceType), c.Total, c.Succeeded, c.Total-c.Succeeded)
		}
		line("\n### Most recent\n")
		line("| Entry | Time (UTC) | Who | Action | On | Outcome | Hash |\n| ---: | --- | --- | --- | --- | --- | --- |")
		for _, e := range s.Recent {
			line("| %d | %s | %s (%s) | `%s` | `%s:%s` | %s | `%.16s` |", e.Seq, e.Timestamp.UTC().Format(time.DateTime), cell(e.ActorEmail), cell(e.ActorRole),
				cell(e.Action), cell(e.ResourceType), cell(e.ResourceID), cell(e.Outcome), e.EntryHash)
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	line("\n---\nSHA-256 of the text above this line: `%s`", hex.EncodeToString(sum[:]))
	return []byte(b.String())
}
