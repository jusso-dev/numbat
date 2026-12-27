package audit

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Formats maps each export format to its content type.
var Formats = map[string]string{
	"csv":   "text/csv; charset=utf-8",
	"jsonl": "application/x-ndjson; charset=utf-8",
	"cef":   "text/plain; charset=utf-8",
}

// Export writes every matching entry, newest first, without holding them all in memory.
func (l *Logger) Export(ctx context.Context, w io.Writer, format string, f Filter) error {
	first := true
	write := map[string]func(io.Writer, []Entry) error{
		"csv":   func(w io.Writer, page []Entry) error { return writeCSV(w, page, first) },
		"jsonl": writeJSONL,
		"cef":   writeCEF,
	}[format]
	if write == nil {
		return fmt.Errorf("unknown audit export format %q", format)
	}
	err := l.Each(ctx, f, func(page []Entry) error {
		err := write(w, page)
		first = false
		return err
	})
	if err == nil && first {
		err = write(w, nil) // an empty CSV still has its header
	}
	return err
}

func writeCSV(out io.Writer, entries []Entry, header bool) error {
	w := csv.NewWriter(out)
	if header {
		if err := w.Write([]string{
			"seq", "id", "timestamp", "actor_id", "actor_email", "actor_role",
			"action", "resource_type", "resource_id", "outcome", "ip_address",
			"prev_hash", "entry_hash", "hash_version", "details_json",
		}); err != nil {
			return err
		}
	}
	for _, e := range entries {
		if err := w.Write([]string{
			strconv.FormatInt(e.Seq, 10),
			sanitizeAuditCSV(e.ID),
			e.Timestamp.UTC().Format(time.RFC3339Nano),
			sanitizeAuditCSV(e.ActorID),
			sanitizeAuditCSV(e.ActorEmail),
			sanitizeAuditCSV(e.ActorRole),
			sanitizeAuditCSV(e.Action),
			sanitizeAuditCSV(e.ResourceType),
			sanitizeAuditCSV(e.ResourceID),
			sanitizeAuditCSV(e.Outcome),
			sanitizeAuditCSV(e.IPAddress),
			e.PrevHash,
			e.EntryHash,
			strconv.Itoa(e.HashVersion),
			sanitizeAuditCSV(e.DetailsJSON),
		}); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func sanitizeAuditCSV(v string) string {
	trimmed := strings.TrimLeft(v, " \t\r")
	if len(trimmed) > 0 {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + v
		}
	}
	if len(v) > 0 && (v[0] == '\t' || v[0] == '\r') {
		return "'" + v
	}
	return v
}

// writeJSONL writes one JSON object to a line, for Log Analytics and other SIEMs. The details are included
// exactly as they were hashed, so an entry can be checked from the export alone.
func writeJSONL(w io.Writer, entries []Entry) error {
	enc := json.NewEncoder(w)
	for _, e := range entries {
		if err := enc.Encode(struct {
			Entry
			DetailsJSON string `json:"details_json"`
		}{e, e.DetailsJSON}); err != nil {
			return err
		}
	}
	return nil
}

var (
	cefHeader    = strings.NewReplacer(`\`, `\\`, "|", `\|`, "\n", " ", "\r", " ")
	cefExtension = strings.NewReplacer(`\`, `\\`, "=", `\=`, "\n", " ", "\r", " ")
)

// writeCEF writes Common Event Format, for Microsoft Sentinel's AMA or Syslog forwarder.
func writeCEF(w io.Writer, entries []Entry) error {
	escHeader, escExt := cefHeader.Replace, cefExtension.Replace
	for _, e := range entries {
		sev := 3
		if e.Outcome != "success" {
			sev = 7
		}
		if strings.Contains(e.Action, "rotate") || strings.Contains(e.Action, "revoke") || strings.Contains(e.Action, "delete") {
			sev = 6
		}
		if _, err := fmt.Fprintf(
			w,
			"CEF:0|Numbat|Numbat|1.0|%s|%s|%d|rt=%d cn1Label=Seq cn1=%d suser=%s spriv=%s act=%s outcome=%s src=%s cs1Label=Resource cs1=%s:%s cs2Label=EntryHash cs2=%s cs3Label=PrevHash cs3=%s\n",
			escHeader(e.Action),
			escHeader(e.Action),
			sev,
			e.Timestamp.UTC().UnixMilli(),
			e.Seq,
			escExt(e.ActorEmail),
			escExt(e.ActorRole),
			escExt(e.Action),
			escExt(e.Outcome),
			escExt(e.IPAddress),
			escExt(e.ResourceType),
			escExt(e.ResourceID),
			escExt(e.EntryHash),
			escExt(e.PrevHash),
		); err != nil {
			return err
		}
	}
	return nil
}
