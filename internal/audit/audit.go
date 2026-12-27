package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// GenesisHash is the well-known previous hash for sequence number 1.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry represents a single tamper-evident record in the hash-chained audit ledger.
type Entry struct {
	Seq          int64          `json:"seq"`
	ID           string         `json:"id"`
	Timestamp    time.Time      `json:"timestamp"`
	ActorID      string         `json:"actor_id"`
	ActorEmail   string         `json:"actor_email"`
	ActorRole    string         `json:"actor_role"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	Outcome      string         `json:"outcome"`
	IPAddress    string         `json:"ip_address,omitempty"`
	Details      map[string]any `json:"details,omitempty"`
	DetailsJSON  string         `json:"-"`
	PrevHash     string         `json:"prev_hash"`
	EntryHash    string         `json:"entry_hash"`
	// HashVersion says how EntryHash was computed. See hashV2.
	HashVersion int `json:"hash_version"`
}

// RecordInput carries the structured fields required to append a new audit record.
type RecordInput struct {
	ActorID      string
	ActorEmail   string
	ActorRole    string
	Action       string
	ResourceType string
	ResourceID   string
	Outcome      string
	IPAddress    string
	Details      map[string]any
}

// Filter scopes audit log queries.
type Filter struct {
	Action       string
	ActorEmail   string
	ResourceType string
	Outcome      string
	Search       string
	Kind         string    // one of Kinds
	Problems     bool      // only what was refused, or did not work
	From, To     time.Time // from the first, up to but not including the second
	Limit        int
	Offset       int
}

// Logger appends and verifies hash-chained audit entries.
type Logger struct {
	db *sql.DB
	mu sync.Mutex

	sealKeys [][]byte // the current key, then the previous one. Empty when seals are off
	// head is the newest entry this process wrote or verified. The database can only grow past it, so if
	// this entry is missing or different, somebody changed the database behind Numbat's back.
	head link
	// altered says what was found, once an entry this process wrote turns out to be missing or different.
	altered string

	statusMu sync.Mutex
	status   *VerificationResult // the last complete check, extended as entries are added
	checked  time.Time
}

// link is one point in the chain.
type link struct {
	seq     int64
	hash    string
	version int
}

// NewLogger constructs an audit Logger over the shared SQLite database.
func NewLogger(db *sql.DB) *Logger {
	return &Logger{db: db}
}

type addressKey struct{}

// WithAddress remembers which address a request came from, so that everything it leads to is recorded with it.
func WithAddress(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, addressKey{}, ip)
}

type tallyKey struct{}

// WithTally counts the entries that are recorded with this context.
func WithTally(ctx context.Context) (context.Context, *atomic.Int32) {
	n := new(atomic.Int32)
	return context.WithValue(ctx, tallyKey{}, n), n
}

// Record appends an immutable, hash-chained audit entry inside a database transaction. What it describes has happened
// already, so it is written even if whoever asked for it has gone.
func (l *Logger) Record(ctx context.Context, in RecordInput) (*Entry, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	e, err := l.record(ctx, in)
	if err != nil {
		log.Printf("AUDIT ENTRY LOST: %s of %s %s by %s: %v", in.Action, in.ResourceType, in.ResourceID, in.ActorEmail, err)
	} else if n, ok := ctx.Value(tallyKey{}).(*atomic.Int32); ok {
		n.Add(1)
	}
	return e, err
}

func (l *Logger) record(ctx context.Context, in RecordInput) (*Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if in.IPAddress == "" {
		in.IPAddress, _ = ctx.Value(addressKey{}).(string)
	}
	if in.Outcome == "" {
		in.Outcome = "success"
	}
	if in.ActorID == "" {
		in.ActorID = "system"
	}
	if in.ActorEmail == "" {
		in.ActorEmail = "system@numbat.local"
	}
	if in.ActorRole == "" {
		in.ActorRole = "system"
	}

	detailsJSON := "{}"
	if len(in.Details) > 0 {
		b, err := json.Marshal(in.Details)
		if err != nil {
			return nil, fmt.Errorf("marshal audit details: %w", err)
		}
		detailsJSON = string(b)
	}

	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin audit tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	prev := link{hash: GenesisHash}
	err = tx.QueryRowContext(ctx, `SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&prev.seq, &prev.hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("query latest audit entry: %w", err)
	}
	if intact, err := l.headIntact(ctx, tx, prev); err != nil {
		return nil, err
	} else if !intact {
		// Put it on the record before carrying on, so the evidence outlives this process.
		l.altered = fmt.Sprintf("entry %d was changed or deleted while Numbat was running", l.head.seq)
		log.Printf("AUDIT LOG ALTERED: %s", l.altered)
		note, err := appendEntry(ctx, tx, prev, RecordInput{
			ActorID: "system", ActorEmail: "system@numbat.local", ActorRole: "system", Action: "audit.log.altered",
			ResourceType: "audit_log", ResourceID: strconv.FormatInt(l.head.seq, 10), Outcome: "failure",
		}, mustJSON(map[string]any{"expected_hash": l.head.hash, "reason": l.altered}))
		if err != nil {
			return nil, err
		}
		prev = link{note.Seq, note.EntryHash, hashVersion}
	}

	e, err := appendEntry(ctx, tx, prev, in, detailsJSON)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit audit tx: %w", err)
	}
	l.head = link{e.Seq, e.EntryHash, hashVersion}
	return e, nil
}

// headIntact reports whether the newest entry this process knows of is still in the database. Entries after
// it are fine: during an upgrade, the old and new servers can both be writing.
func (l *Logger) headIntact(ctx context.Context, tx *sql.Tx, newest link) (bool, error) {
	if l.head.seq == 0 || (newest.seq == l.head.seq && newest.hash == l.head.hash) {
		return true, nil
	}
	var hash string
	err := tx.QueryRowContext(ctx, `SELECT entry_hash FROM audit_log WHERE seq = ?`, l.head.seq).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return hash == l.head.hash, err
}

func appendEntry(ctx context.Context, tx *sql.Tx, prev link, in RecordInput, detailsJSON string) (*Entry, error) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	storedTime := now.Format(time.RFC3339Nano)
	e := &Entry{
		Seq: prev.seq + 1, ID: uuid.NewString(), Timestamp: now, ActorID: in.ActorID, ActorEmail: in.ActorEmail, ActorRole: in.ActorRole,
		Action: in.Action, ResourceType: in.ResourceType, ResourceID: in.ResourceID, Outcome: in.Outcome, IPAddress: in.IPAddress,
		Details: in.Details, DetailsJSON: detailsJSON, PrevHash: prev.hash, HashVersion: hashVersion,
	}
	e.EntryHash = hashV2(e, storedTime)
	_, err := tx.ExecContext(ctx, "INSERT INTO audit_log ("+entryColumns+") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		e.Seq, e.ID, storedTime, e.ActorID, e.ActorEmail, e.ActorRole, e.Action, e.ResourceType, e.ResourceID,
		e.Outcome, e.IPAddress, e.DetailsJSON, e.PrevHash, e.EntryHash, e.HashVersion)
	if err != nil {
		return nil, fmt.Errorf("insert audit entry: %w", err)
	}
	return e, nil
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

const entryColumns = `seq, id, timestamp, actor_id, actor_email, actor_role, action, resource_type, resource_id,
	outcome, ip_address, details_json, prev_hash, entry_hash, hash_version`

// scanEntry also returns the timestamp as it was stored, because that is what was hashed.
func scanEntry(rows *sql.Rows) (e Entry, storedTime string, err error) {
	err = rows.Scan(&e.Seq, &e.ID, &storedTime, &e.ActorID, &e.ActorEmail, &e.ActorRole, &e.Action, &e.ResourceType, &e.ResourceID,
		&e.Outcome, &e.IPAddress, &e.DetailsJSON, &e.PrevHash, &e.EntryHash, &e.HashVersion)
	if err != nil {
		return e, "", fmt.Errorf("scan audit entry: %w", err)
	}
	e.Timestamp, _ = time.Parse(time.RFC3339Nano, storedTime)
	if e.DetailsJSON != "" {
		_ = json.Unmarshal([]byte(e.DetailsJSON), &e.Details)
	}
	return e, storedTime, nil
}

func (f Filter) where() (string, []any) {
	where := []string{"1=1"}
	var args []any
	if f.Action != "" {
		where = append(where, "action LIKE ?")
		args = append(args, "%"+f.Action+"%")
	}
	if f.ActorEmail != "" {
		where = append(where, "actor_email LIKE ?")
		args = append(args, "%"+f.ActorEmail+"%")
	}
	if f.ResourceType != "" {
		where = append(where, "resource_type = ?")
		args = append(args, f.ResourceType)
	}
	if f.Outcome != "" {
		where = append(where, "outcome = ?")
		args = append(args, f.Outcome)
	}
	if prefixes := kinds[f.Kind]; len(prefixes) > 0 {
		any := make([]string, len(prefixes))
		for i, prefix := range prefixes {
			any[i] = "substr(action, 1, ?) = ?"
			args = append(args, len(prefix), prefix)
		}
		where = append(where, "("+strings.Join(any, " OR ")+")")
	}
	if f.Problems {
		where = append(where, "outcome NOT IN (?"+strings.Repeat(", ?", len(fine)-1)+")")
		for _, outcome := range fine {
			args = append(args, outcome)
		}
	}
	// Times are stored in UTC, in a form that sorts as text.
	const sortable = "2006-01-02T15:04:05"
	if !f.From.IsZero() {
		where = append(where, "timestamp >= ?")
		args = append(args, f.From.UTC().Format(sortable))
	}
	if !f.To.IsZero() {
		where = append(where, "timestamp < ?")
		args = append(args, f.To.UTC().Format(sortable))
	}
	if f.Search != "" {
		where = append(where, "(action LIKE ? OR resource_id LIKE ? OR actor_email LIKE ? OR details_json LIKE ?)")
		q := "%" + f.Search + "%"
		args = append(args, q, q, q, q)
	}
	return strings.Join(where, " AND "), args
}

// FirstEntryAt is when Numbat first recorded something, which is about when it was set up. It is zero for a new database.
func (l *Logger) FirstEntryAt(ctx context.Context) (time.Time, error) {
	var at string
	err := l.db.QueryRowContext(ctx, `SELECT timestamp FROM audit_log ORDER BY seq LIMIT 1`).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, at)
}

// List returns one page of entries, newest first, and how many match in total.
func (l *Logger) List(ctx context.Context, f Filter) ([]Entry, int, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	where, args := f.where()
	var total int
	if err := l.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count audit entries: %w", err)
	}
	entries, err := l.query(ctx, "WHERE "+where+" ORDER BY seq DESC LIMIT ? OFFSET ?", append(args, f.Limit, max(f.Offset, 0))...)
	return entries, total, err
}

func (l *Logger) query(ctx context.Context, clause string, args ...any) ([]Entry, error) {
	rows, err := l.db.QueryContext(ctx, "SELECT "+entryColumns+" FROM audit_log "+clause, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit entries: %w", err)
	}
	defer rows.Close()
	entries := make([]Entry, 0)
	for rows.Next() {
		e, _, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// pageSize keeps each query short. The database has one connection, so a long one would stall the server.
const pageSize = 2000

// Each calls fn with every matching entry, newest first, a page at a time. Limit and Offset are ignored.
func (l *Logger) Each(ctx context.Context, f Filter, fn func([]Entry) error) error {
	where, args := f.where()
	before := int64(math.MaxInt64)
	for {
		page, err := l.query(ctx, "WHERE "+where+" AND seq < ? ORDER BY seq DESC LIMIT ?", append(slices.Clone(args), before, pageSize)...)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			return nil
		}
		if err := fn(page); err != nil {
			return err
		}
		before = page[len(page)-1].Seq
	}
}
