package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// LocalAuditSink writes append-only JSONL records on the endpoint for every Auto-Heal task decision,
// enabling independent collection by Azure Monitor Agent or Sentinel forwarders.
type LocalAuditSink struct {
	mu   sync.Mutex
	path string
}

// LocalAuditEvent represents one endpoint-side Auto-Heal execution, rejection, or lifecycle record.
type LocalAuditEvent struct {
	Timestamp    time.Time               `json:"timestamp"`
	EventType    string                  `json:"event_type,omitempty"`
	TaskID       string                  `json:"task_id,omitempty"`
	JobID        string                  `json:"job_id,omitempty"`
	DeviceID     string                  `json:"device_id"`
	ActionType   protocol.HealActionType `json:"action_type,omitempty"`
	DryRun       bool                    `json:"dry_run,omitempty"`
	ApprovedBy   string                  `json:"approved_by,omitempty"`
	Status       string                  `json:"status"`
	ExitCode     int                     `json:"exit_code"`
	Details      string                  `json:"details,omitempty"`
	ErrorMessage string                  `json:"error_message,omitempty"`
}

// NewLocalAuditSink creates a file-backed JSONL audit sink (no-op if path is empty).
func NewLocalAuditSink(path string) *LocalAuditSink {
	if path == "" {
		return nil
	}
	return &LocalAuditSink{path: path}
}

// Write appends one JSONL record with strict 0600 file permissions.
func (s *LocalAuditSink) Write(ev LocalAuditEvent) error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}
