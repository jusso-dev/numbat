package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// FindBackup returns the backup that somebody asked for: "latest", the name of one in dir, or a path.
func FindBackup(ctx context.Context, dir, name string) (string, error) {
	all, err := ListBackups(dir)
	if err != nil {
		return "", err
	}
	if name == "latest" && len(all) > 0 {
		// A server that starts on an empty disk soon backs that up, and it would be the newest.
		if n, err := BackupEndpoints(ctx, all[0].Path); err == nil && n == 0 {
			for _, older := range all[1:] {
				if n, err := BackupEndpoints(ctx, older.Path); err == nil && n > 0 {
					return "", fmt.Errorf("the newest backup, %s, has no endpoints in it, and %s has %d. Give the name of the one you want", filepath.Base(all[0].Path), filepath.Base(older.Path), n)
				}
			}
		}
		return all[0].Path, nil
	}
	for _, path := range []string{filepath.Join(dir, name), name} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	if len(all) == 0 {
		return "", fmt.Errorf("there is no backup called %q, and none in %s", name, dir)
	}
	names := make([]string, 0, len(all))
	for _, b := range all {
		names = append(names, filepath.Base(b.Path))
	}
	return "", fmt.Errorf("there is no backup called %q. These are in %s: %s", name, dir, strings.Join(names, ", "))
}

// Restore puts a backup in the place of a database, for a server that has been stopped. It changes nothing until the
// backup has been read from end to end and copied. The old database is kept, and kept is where. It is empty when the
// backup was already in place, so a container that keeps restarting does not restore again and again.
func Restore(ctx context.Context, path, backup string, now time.Time) (kept string, err error) {
	made, err := backupMade(ctx, backup)
	if err != nil {
		return "", err
	}
	if err := checkBackup(ctx, backup); err != nil {
		return "", err
	}
	next := path + ".restoring"
	defer os.Remove(next)
	if err := copyFile(backup, next); err != nil {
		return "", fmt.Errorf("copy the backup: %w", err)
	}

	_, err = os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.Rename(next, path); err != nil {
			return "", err
		}
		return "nowhere, because there was none", nil
	}
	if err != nil {
		return "", err
	}
	// A server that has started on it since would have left a log beside it, or cleared the mark.
	log, _ := os.Stat(path + "-wal")
	if at, err := backupMade(ctx, path); err == nil && at == made && (log == nil || log.Size() == 0) {
		return "", nil
	}
	// The lock is held until the new database is in place, so that no server can start on the old one in between. A
	// damaged database cannot be locked, and that is a reason to restore.
	held, err := sql.Open("sqlite", path)
	if err != nil {
		return "", err
	}
	defer held.Close()
	held.SetMaxOpenConns(1)
	switch err := lockForThisServer(held); {
	case errors.Is(err, ErrInUse):
		return "", fmt.Errorf("%w. Stop it first", ErrInUse)
	case err == nil:
		// This moves everything in the log into the database, and then there is no log. Closing a database deletes its log
		// by name, which by then could be the new one's.
		_, err = held.ExecContext(ctx, "PRAGMA journal_mode = DELETE")
		if err == nil {
			_, err = held.ExecContext(ctx, "BEGIN EXCLUSIVE; COMMIT")
		}
		if err != nil {
			_ = held.Close()
		}
	default:
		_ = held.Close()
	}
	if runtime.GOOS == "windows" {
		_ = held.Close() // an open file cannot be moved there
	}

	kept = path + ".before-restore-" + now.UTC().Format("20060102-150405")
	// The log of a damaged database must not be read into the new one.
	for _, end := range []string{"-wal", "-shm"} {
		if err := os.Rename(path+end, kept+end); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("move the old database: %w", err)
		}
	}
	// With a second name for the old file, there is a database at path the whole time.
	if err := os.Link(path, kept); err != nil {
		if err := os.Rename(path, kept); err != nil {
			return "", fmt.Errorf("move the old database: %w", err)
		}
	}
	if err := os.Rename(next, path); err != nil {
		return "", fmt.Errorf("the old database is at %s, and the backup could not take its place: %w", kept, err)
	}
	return kept, nil
}

// BackupEndpoints counts the endpoints in a backup.
func BackupEndpoints(ctx context.Context, path string) (int, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		return 0, err
	}
	defer db.Close()
	var n int
	err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices`).Scan(&n)
	return n, err
}

// backupMade returns when a backup was made, as it says itself. A database that has been in use since does not say.
func backupMade(ctx context.Context, path string) (string, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		return "", err
	}
	defer db.Close()
	var made string
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, BackupMadeKey).Scan(&made); err != nil || made == "" {
		return "", fmt.Errorf("%s is not a backup that Numbat made, or it is damaged", path)
	}
	return made, nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// prepareFile makes sure that the server can use its database, and that nobody else on the computer can read it. SQLite
// only says "unable to open database file".
func prepareFile(path string) error {
	if path == ":memory:" || strings.HasPrefix(path, "file:") {
		return nil
	}
	who := "the user that the server runs as"
	if uid := os.Getuid(); uid >= 0 {
		who += fmt.Sprintf(" (%d)", uid)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	switch {
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("the server cannot read and write %s. Make it belong to %s", path, who)
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("the folder for %s does not exist", path)
	case err != nil:
		return err
	}
	_ = f.Close()
	_ = os.Chmod(path, 0o600) // some network storage has no permissions to change
	// The write-ahead log goes in the same folder.
	probe, err := os.CreateTemp(filepath.Dir(path), ".numbat-*")
	if err != nil {
		return fmt.Errorf("the server cannot write in %s. Make it belong to %s: %w", filepath.Dir(path), who, err)
	}
	_ = probe.Close()
	return os.Remove(probe.Name())
}
