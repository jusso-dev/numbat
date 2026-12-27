package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOnlyOneServerCanUseADatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "numbat.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); !errors.Is(err, ErrInUse) {
		t.Fatalf("a second server opened it: %v", err)
	}
	if _, err := os.Stat(path + "-shm"); !errors.Is(err, os.ErrNotExist) {
		t.Error("shared memory is in use, which does not work on network storage")
	}
	if err := first.SetSetting(context.Background(), "k", "v"); err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatalf("the next server could not take over: %v", err)
	}
	defer second.Close()
	if v, _, _ := second.GetSetting(context.Background(), "k"); v != "v" {
		t.Fatal("the last change was lost")
	}
}

func TestBackupsAreCompleteAndTidy(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	st, err := Open(filepath.Join(root, "numbat.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dir := filepath.Join(root, "backups")
	if list, err := ListBackups(dir); err != nil || len(list) != 0 {
		t.Fatalf("got %v, %v", list, err)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for day := range 5 {
		_ = st.SetSetting(ctx, "day", time.Duration(day).String())
		if _, err := st.Backup(ctx, dir, 3, start.AddDate(0, 0, day)); err != nil {
			t.Fatal(err)
		}
	}
	keepsake := filepath.Join(dir, "numbat-before-upgrade.db")
	_ = os.WriteFile(keepsake, []byte("mine"), 0o600)
	list, err := ListBackups(dir)
	if err != nil || len(list) != 3 || !list[0].MadeAt.Equal(start.AddDate(0, 0, 4)) {
		t.Fatalf("got %+v, %v", list, err)
	}
	if info, _ := os.Stat(list[0].Path); info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the backup: %v", info.Mode())
	}
	if _, err := os.Stat(keepsake); err != nil {
		t.Error("deleted a file it did not make")
	}
	restored, err := Open(list[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if v, _, _ := restored.GetSetting(ctx, "day"); v != time.Duration(4).String() {
		t.Fatalf("restored %q", v)
	}
}
