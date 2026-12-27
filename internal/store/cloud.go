package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// SaveCloudSnapshot keeps what a cloud service looked like, instead of what it looked like before.
func (s *Store) SaveCloudSnapshot(ctx context.Context, service string, at time.Time, snapshot string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO cloud_snapshots (service, synced_at, snapshot_json) VALUES (?, ?, ?)
		ON CONFLICT(service) DO UPDATE SET synced_at = excluded.synced_at, snapshot_json = excluded.snapshot_json
	`, service, at.UTC().Format(time.RFC3339), snapshot)
	return err
}

// CloudSnapshot returns the last one for a service, or nothing if there is none.
func (s *Store) CloudSnapshot(ctx context.Context, service string) (string, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT snapshot_json FROM cloud_snapshots WHERE service = ?`, service).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return raw, err
}
