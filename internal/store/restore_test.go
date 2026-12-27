package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRestoringABackup(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	path, backups := filepath.Join(dir, "numbat.db"), filepath.Join(dir, "backups")
	at := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	says := func() string {
		t.Helper()
		st, err := Open(path)
		must(err)
		defer st.Close()
		v, _, err := st.GetSetting(ctx, "note")
		must(err)
		must(st.SetSettings(ctx, map[string]string{BackupMadeKey: ""})) // as the server does when it starts
		return v
	}
	st, err := Open(path)
	must(err)
	must(st.SetSetting(ctx, "note", "before"))
	backup, err := st.Backup(ctx, backups, 5, at)
	must(err)
	must(st.SetSetting(ctx, "note", "after"))

	if _, err := Restore(ctx, path, backup.Path, at); !errors.Is(err, ErrInUse) {
		t.Fatalf("it restored under a running server: %v", err)
	}
	must(st.Close())

	damaged := filepath.Join(dir, "damaged.db")
	raw, err := os.ReadFile(backup.Path)
	must(err)
	must(os.WriteFile(damaged, raw[:len(raw)/2], 0o600))
	other := filepath.Join(dir, "other.db")
	must(os.WriteFile(other, []byte("not a database"), 0o600))
	for _, bad := range []string{damaged, other, path} {
		if _, err := Restore(ctx, path, bad, at); err == nil {
			t.Fatalf("%s was restored", bad)
		}
	}
	if says() != "after" {
		t.Fatal("a backup that was refused changed the database")
	}

	kept, err := Restore(ctx, path, backup.Path, at)
	must(err)
	if again, err := Restore(ctx, path, backup.Path, at.Add(time.Minute)); err != nil || again != "" {
		t.Errorf("a container that keeps restarting would restore every time: %q %v", again, err)
	}
	if got := says(); got != "before" {
		t.Errorf("got %q after the restore", got)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the database: %v %v", info.Mode(), err)
	}
	old, err := Open(kept)
	if err != nil {
		t.Fatalf("the old database was not kept: %v", err)
	}
	if v, _, _ := old.GetSetting(ctx, "note"); v != "after" {
		t.Errorf("the old database lost what was last written to it: %q", v)
	}
	must(old.Close())

	// The usual reason to restore.
	must(os.WriteFile(path, []byte("a disk fault"), 0o600))
	must(os.WriteFile(path+"-wal", []byte("and its log"), 0o600))
	if _, err := Restore(ctx, path, backup.Path, at.Add(2*time.Minute)); err != nil {
		t.Errorf("a damaged database could not be replaced: %v", err)
	}
	if _, err := os.Stat(path + "-wal"); err == nil {
		t.Error("the log of the damaged database was left for the new one")
	}
	if got := says(); got != "before" {
		t.Errorf("got %q in place of the damaged one", got)
	}
	must(os.Remove(path))
	if _, err := Restore(ctx, path, backup.Path, at.Add(3*time.Minute)); err != nil {
		t.Errorf("a missing database could not be replaced: %v", err)
	}
}

func TestFindingABackup(t *testing.T) {
	dir := t.TempDir()
	if _, err := FindBackup(t.Context(), dir, "latest"); err == nil || !strings.Contains(err.Error(), "none in") {
		t.Errorf("%v", err)
	}
	for _, name := range []string{"numbat-20270101-000000.db", "numbat-20270102-000000.db"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for ask, want := range map[string]string{"latest": "numbat-20270102-000000.db", "numbat-20270101-000000.db": "numbat-20270101-000000.db", filepath.Join(dir, "numbat-20270101-000000.db"): "numbat-20270101-000000.db"} {
		if got, err := FindBackup(t.Context(), dir, ask); err != nil || filepath.Base(got) != want {
			t.Errorf("%s: %s %v", ask, got, err)
		}
	}
	if _, err := FindBackup(t.Context(), dir, "yesterday"); err == nil || !strings.Contains(err.Error(), "numbat-20270102-000000.db") {
		t.Errorf("it does not say what there is: %v", err)
	}
}

func TestTheLatestBackupIsNotAnEmptyOne(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	backup := func(day int, endpoints ...string) string {
		t.Helper()
		st, err := Open(filepath.Join(t.TempDir(), "numbat.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		for _, id := range endpoints {
			if err := st.UpsertDevice(ctx, &Device{ID: id, Hostname: id, LastSeenAt: time.Now()}, ""); err != nil {
				t.Fatal(err)
			}
		}
		b, err := st.Backup(ctx, dir, 9, time.Date(2027, 1, day, 0, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		return filepath.Base(b.Path)
	}
	good, empty := backup(1, "a", "b"), backup(2)
	if got, err := FindBackup(ctx, dir, "latest"); err == nil || !strings.Contains(err.Error(), good+" has 2") {
		t.Errorf("it would restore an empty database over a real one: %s %v", got, err)
	}
	if got, err := FindBackup(ctx, dir, empty); err != nil || filepath.Base(got) != empty {
		t.Errorf("somebody who asks for it by name can have it: %s %v", got, err)
	}
	newest := backup(3, "a")
	if got, err := FindBackup(ctx, dir, "latest"); err != nil || filepath.Base(got) != newest {
		t.Errorf("%s %v", got, err)
	}
}

func TestADatabaseThatCannotBeOpenedSaysWhy(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can open anything")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "numbat.db")
	if err := os.WriteFile(path, nil, 0o000); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "Make it belong to the user that the server runs as") {
		t.Errorf("%v", err)
	}
	if _, err := Open(filepath.Join(dir, "missing", "numbat.db")); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("%v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("everybody on the computer can read the inventory: %v", info.Mode())
	}
}
