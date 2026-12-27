package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// unreadable is where the journal keeps the time at which an earlier one could not be read.
const unreadable = "journal unreadable at"

// ReplayGuard prevents previously processed signed Auto-Heal task manifests from being replayed
// on an endpoint, even if they are re-delivered prior to ExpiresAt.
type ReplayGuard struct {
	mu      sync.Mutex
	path    string
	records map[string]time.Time
	ttl     time.Duration
}

// NewReplayGuard loads or initialises a replay-protection journal at path (or in-memory if path is empty).
func NewReplayGuard(path string) *ReplayGuard {
	rg := &ReplayGuard{
		path:    path,
		records: make(map[string]time.Time),
		ttl:     7 * 24 * time.Hour,
	}
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil && json.Unmarshal(raw, &rg.records) != nil {
			// What ran before now is unknown, so nothing signed before now may run.
			rg.records = map[string]time.Time{unreadable: time.Now().UTC()}
		}
	}
	return rg
}

// HasExecuted reports whether taskID has already been processed within the retention window.
func (r *ReplayGuard) HasExecuted(taskID string, now time.Time) bool {
	if r == nil || taskID == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if since, damaged := r.records[unreadable]; damaged {
		_, issued, _ := strings.Cut(taskID, "@")
		if at, err := time.Parse(time.RFC3339Nano, issued); err != nil || !at.After(since) {
			return true
		}
	}
	ts, ok := r.records[taskID]
	if !ok {
		return false
	}
	return now.Sub(ts) < r.ttl
}

// MarkExecuted records a taskID, prunes expired entries, and persists the journal with 0600 permissions.
func (r *ReplayGuard) MarkExecuted(taskID string, now time.Time) error {
	if r == nil || taskID == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records[taskID] = now.UTC()
	for id, ts := range r.records {
		if now.Sub(ts) >= r.ttl {
			delete(r.records, id)
		}
	}
	if r.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(r.records, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(r.path, raw, 0o600)
}
