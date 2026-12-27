package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"
)

// hashVersion is how new entries are hashed.
//
// Version 1 joined the fields with "|", so moving text between two neighbouring fields could leave the hash
// unchanged, and it left out the entry's ID. Entries written that way can still be checked.
const hashVersion = 2

// hashV2 hashes every field of an entry. Each is preceded by its length, so no two entries hash alike.
//
// To check an entry independently, compute the SHA-256 of "numbat-audit-v2" followed by these fields, each
// written as an 8 byte big-endian length and then the text itself: prev_hash, seq, id, timestamp, actor_id,
// actor_email, actor_role, action, resource_type, resource_id, outcome, ip_address, details_json.
func hashV2(e *Entry, storedTime string) string {
	h := sha256.New()
	h.Write([]byte("numbat-audit-v2"))
	for _, field := range []string{
		e.PrevHash, strconv.FormatInt(e.Seq, 10), e.ID, storedTime, e.ActorID, e.ActorEmail, e.ActorRole,
		e.Action, e.ResourceType, e.ResourceID, e.Outcome, e.IPAddress, e.DetailsJSON,
	} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		h.Write(size[:])
		h.Write([]byte(field))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hashV1(e *Entry, storedTime string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		e.PrevHash, strconv.FormatInt(e.Seq, 10), storedTime, e.ActorID, e.ActorEmail, e.ActorRole,
		e.Action, e.ResourceType, e.ResourceID, e.Outcome, e.IPAddress, e.DetailsJSON,
	}, "|")))
	return hex.EncodeToString(sum[:])
}

// VerificationResult reports whether the audit log is complete and unchanged.
type VerificationResult struct {
	Valid             bool      `json:"valid"`
	CheckedEntries    int       `json:"checked_entries"`
	LatestSeq         int64     `json:"latest_seq"`
	LatestHash        string    `json:"latest_hash"`
	FirstCorruptedSeq int64     `json:"first_corrupted_seq,omitempty"`
	FailureReason     string    `json:"failure_reason,omitempty"`
	VerifiedAt        time.Time `json:"verified_at"`

	// Entries up to SealedTo cannot be rewritten by someone who only has the database. Zero means there are
	// no seals, so the chain shows accidental damage and partial edits but not a complete rewrite.
	SealedTo    int64     `json:"sealed_to"`
	SealedAt    time.Time `json:"sealed_at,omitzero"`
	SealedSince time.Time `json:"sealed_since,omitzero"`
	// UncheckedSeals were made with an earlier secret, so they can no longer be checked.
	UncheckedSeals int `json:"unchecked_seals,omitempty"`
}

func (r *VerificationResult) fail(seq int64, format string, args ...any) *VerificationResult {
	r.Valid = false
	r.FirstCorruptedSeq = seq
	r.FailureReason = fmt.Sprintf(format, args...)
	return r
}

// VerifyChain checks every entry and every seal.
func (l *Logger) VerifyChain(ctx context.Context) (*VerificationResult, error) {
	res, err := l.verifyFrom(ctx, link{hash: GenesisHash, version: 1}, 0)
	if err != nil {
		return nil, err
	}
	l.statusMu.Lock()
	kept := *res
	l.status, l.checked = &kept, time.Now()
	l.statusMu.Unlock()
	return res, nil
}

// fullCheckEvery is how stale a complete check may be before Status repeats it.
const fullCheckEvery = 15 * time.Minute

// Status reports on the audit log without reading all of it each time. It checks entries added since the
// last complete check, and repeats the complete check when that one is old. A failure is never forgotten
// until a complete check passes.
func (l *Logger) Status(ctx context.Context) (*VerificationResult, error) {
	l.statusMu.Lock()
	last, checked := l.status, l.checked
	l.statusMu.Unlock()
	if last == nil || !last.Valid || last.LatestSeq == 0 || time.Since(checked) > fullCheckEvery {
		return l.VerifyChain(ctx)
	}
	var hash string
	err := l.db.QueryRowContext(ctx, `SELECT entry_hash FROM audit_log WHERE seq = ?`, last.LatestSeq).Scan(&hash)
	if err != nil || hash != last.LatestHash {
		return l.VerifyChain(ctx) // says exactly what is wrong
	}
	res, err := l.verifyFrom(ctx, link{last.LatestSeq, last.LatestHash, hashVersion}, last.CheckedEntries)
	if err != nil {
		return nil, err
	}
	l.statusMu.Lock()
	kept := *res
	l.status = &kept
	l.statusMu.Unlock()
	return res, nil
}

// verifyFrom checks the entries after start, which must itself be known to be good.
func (l *Logger) verifyFrom(ctx context.Context, start link, alreadyChecked int) (*VerificationResult, error) {
	res := &VerificationResult{Valid: true, CheckedEntries: alreadyChecked, LatestSeq: start.seq, LatestHash: start.hash, VerifiedAt: time.Now().UTC()}
	l.mu.Lock()
	head, altered := l.head, l.altered
	l.mu.Unlock()
	if altered != "" {
		return res.fail(head.seq, "%s", altered), nil
	}

	seals, err := l.seals(ctx)
	if err != nil {
		return nil, err
	}
	sealed := map[int64]string{}
	for _, s := range seals {
		if !s.known {
			res.UncheckedSeals++
			continue
		}
		if !s.genuine {
			return res.fail(s.Seq, "the seal on entry %d was altered", s.Seq), nil
		}
		sealed[s.Seq] = s.Hash
		if res.SealedSince.IsZero() {
			res.SealedSince = s.At
		}
		res.SealedTo, res.SealedAt = s.Seq, s.At
	}
	if s := sealed[start.seq]; s != "" && s != start.hash {
		return res.fail(start.seq, "entry %d does not match its seal, so the log was rewritten", start.seq), nil
	}

	prev := start
	for {
		rows, err := l.db.QueryContext(ctx, "SELECT "+entryColumns+" FROM audit_log WHERE seq > ? ORDER BY seq LIMIT ?", prev.seq, pageSize)
		if err != nil {
			return nil, fmt.Errorf("query audit chain: %w", err)
		}
		n := 0
		for rows.Next() {
			e, storedTime, err := scanEntry(rows)
			if err != nil {
				_ = rows.Close()
				return nil, err
			}
			n++
			res.CheckedEntries++
			if why := checkEntry(&e, storedTime, prev); why != "" {
				_ = rows.Close()
				return res.fail(e.Seq, "%s", why), nil
			}
			if s := sealed[e.Seq]; s != "" && s != e.EntryHash {
				_ = rows.Close()
				return res.fail(e.Seq, "entry %d does not match its seal, so the log was rewritten", e.Seq), nil
			}
			if e.Seq == head.seq && e.EntryHash != head.hash {
				_ = rows.Close()
				return res.fail(e.Seq, "entry %d is not the one Numbat wrote", e.Seq), nil
			}
			prev = link{e.Seq, e.EntryHash, e.HashVersion}
			res.LatestSeq, res.LatestHash = e.Seq, e.EntryHash
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if n < pageSize {
			break
		}
	}
	if missing := max(head.seq, res.SealedTo); res.LatestSeq < missing {
		return res.fail(res.LatestSeq+1, "entries %d to %d were deleted from the end of the log", res.LatestSeq+1, missing), nil
	}
	return res, nil
}

func checkEntry(e *Entry, storedTime string, prev link) string {
	switch {
	case e.Seq != prev.seq+1:
		return fmt.Sprintf("entry %d is missing", prev.seq+1)
	case e.PrevHash != prev.hash:
		return fmt.Sprintf("entry %d does not follow the entry before it", e.Seq)
	case e.HashVersion < prev.version:
		return fmt.Sprintf("entry %d claims to use an older hash than the entry before it", e.Seq)
	}
	want := ""
	switch e.HashVersion {
	case 1:
		want = hashV1(e, storedTime)
	case hashVersion:
		want = hashV2(e, storedTime)
	default:
		return fmt.Sprintf("entry %d uses a hash this version of Numbat does not know", e.Seq)
	}
	if e.EntryHash != want {
		return fmt.Sprintf("the content of entry %d was changed", e.Seq)
	}
	return ""
}

// seal is a keyed signature over one point in the chain, and so over everything before it.
type seal struct {
	Seq     int64
	Hash    string
	At      time.Time
	known   bool // made with a secret this server has
	genuine bool
}

// SetSealSecret turns on seals. The secret must be kept outside the database, because its purpose is to
// expose changes made by someone who has the database. previous is the secret before it was last changed, so
// that older seals can still be checked, or empty.
func (l *Logger) SetSealSecret(secret, previous string) {
	l.sealKeys = nil
	for _, s := range []string{secret, previous} {
		if s != "" {
			mac := hmac.New(sha256.New, []byte(s))
			mac.Write([]byte("numbat audit seal"))
			l.sealKeys = append(l.sealKeys, mac.Sum(nil))
		}
	}
}

func sealKeyID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:4])
}

func sealMAC(key []byte, seq int64, hash, at string) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%d\n%s\n%s", seq, hash, at)
	return hex.EncodeToString(mac.Sum(nil))
}

// Seal signs the newest entry, if it is not sealed already. Check the chain first: sealing a damaged one
// would vouch for it. The seal is also written to the server's log, which is normally collected somewhere
// a person with access to the database cannot reach.
func (l *Logger) Seal(ctx context.Context, verified *VerificationResult) error {
	if len(l.sealKeys) == 0 || !verified.Valid || verified.LatestSeq == 0 || verified.LatestSeq == verified.SealedTo {
		return nil
	}
	at := time.Now().UTC().Format(time.RFC3339)
	_, err := l.db.ExecContext(ctx, `INSERT INTO audit_seals (seq, entry_hash, sealed_at, key_id, mac) VALUES (?, ?, ?, ?, ?) ON CONFLICT(seq) DO NOTHING`,
		verified.LatestSeq, verified.LatestHash, at, sealKeyID(l.sealKeys[0]), sealMAC(l.sealKeys[0], verified.LatestSeq, verified.LatestHash, at))
	if err != nil {
		return fmt.Errorf("seal audit log: %w", err)
	}
	log.Printf("audit log sealed: entry=%d hash=%s at=%s", verified.LatestSeq, verified.LatestHash, at)
	return nil
}

func (l *Logger) seals(ctx context.Context) ([]seal, error) {
	if len(l.sealKeys) == 0 {
		return nil, nil
	}
	rows, err := l.db.QueryContext(ctx, `SELECT seq, entry_hash, sealed_at, key_id, mac FROM audit_seals ORDER BY seq`)
	if err != nil {
		return nil, fmt.Errorf("query audit seals: %w", err)
	}
	defer rows.Close()
	var out []seal
	for rows.Next() {
		var s seal
		var at, keyID, mac string
		if err := rows.Scan(&s.Seq, &s.Hash, &at, &keyID, &mac); err != nil {
			return nil, err
		}
		s.At, _ = time.Parse(time.RFC3339, at)
		for _, key := range l.sealKeys {
			if sealKeyID(key) == keyID {
				s.known = true
				s.genuine = hmac.Equal([]byte(mac), []byte(sealMAC(key, s.Seq, s.Hash, at)))
			}
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
