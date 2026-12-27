package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// ErrInUse means another Numbat server has the database open.
var ErrInUse = errors.New("another Numbat server is using this database")

// lockForThisServer takes the database for this process alone, until it closes. Two servers writing to one
// database would each miss what the other wrote. Exclusive locking also means the write-ahead log needs no
// shared memory, which does not work on network storage.
func lockForThisServer(db *sql.DB) error {
	for _, pragma := range []string{
		"PRAGMA busy_timeout = 2000",
		"PRAGMA locking_mode = EXCLUSIVE", // before journal_mode, or shared memory is used anyway
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = FULL", // an audit entry that was acknowledged survives a power cut
		"PRAGMA foreign_keys = ON",
		"PRAGMA secure_delete = ON",
		"BEGIN IMMEDIATE", // the lock is only taken when something is written
		"COMMIT",
	} {
		if _, err := db.Exec(pragma); err != nil {
			if strings.Contains(err.Error(), "SQLITE_BUSY") || strings.Contains(err.Error(), "database is locked") {
				return ErrInUse
			}
			return fmt.Errorf("prepare database: %w", err)
		}
	}
	return nil
}

const backupPrefix, backupSuffix = "numbat-", ".db"

// Backup is a complete copy of the database.
type Backup struct {
	Path    string    `json:"path"`
	MadeAt  time.Time `json:"made_at"`
	SizeKiB int64     `json:"size_kib"`
}

// Backup writes a copy of the whole database into dir and removes all but the newest keep. The copy is
// complete and consistent even while the server is busy. Secrets in it stay encrypted.
func (s *Store) Backup(ctx context.Context, dir string, keep int, now time.Time) (*Backup, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("backup folder: %w", err)
	}
	name := backupPrefix + now.UTC().Format("20060102-150405") + backupSuffix
	tmp, final := filepath.Join(dir, "."+name+".part"), filepath.Join(dir, name)
	_ = os.Remove(tmp)
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("write backup: %w", err)
	}
	if err := markBackup(ctx, tmp, now); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := checkBackup(ctx, tmp); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, final); err != nil {
		return nil, fmt.Errorf("finish backup: %w", err)
	}
	all, err := ListBackups(dir)
	if err != nil {
		return nil, err
	}
	for i := keep; i < len(all); i++ {
		if err := os.Remove(all[i].Path); err != nil {
			return nil, fmt.Errorf("remove old backup: %w", err)
		}
	}
	return &all[0], nil
}

// BackupMadeKey is only set inside a backup. A server that finds it at start-up is running on a restored one, where work
// that has been stopped since still looks as if it should go on.
const BackupMadeKey = "restored_from_backup_made"

func markBackup(ctx context.Context, path string, at time.Time) error {
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		BackupMadeKey, at.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("mark backup: %w", err)
	}
	return nil
}

// checkBackup opens a copy and reads all of it. A backup nobody has read is only a hope.
func checkBackup(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&result); err != nil {
		return fmt.Errorf("check backup: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("the backup is damaged: %s", result)
	}
	return nil
}

// ListBackups returns the backups in a folder, newest first.
func ListBackups(dir string) ([]Backup, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Backup
	for _, e := range entries {
		stampText, isBackup := strings.CutPrefix(strings.TrimSuffix(e.Name(), backupSuffix), backupPrefix)
		at, err := time.Parse("20060102-150405", stampText)
		if !isBackup || err != nil || !strings.HasSuffix(e.Name(), backupSuffix) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		out = append(out, Backup{Path: filepath.Join(dir, e.Name()), MadeAt: at, SizeKiB: info.Size() >> 10})
	}
	slices.SortFunc(out, func(a, b Backup) int { return b.MadeAt.Compare(a.MadeAt) })
	return out, nil
}
