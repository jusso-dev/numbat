package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func makeSampleSnapshot(t *testing.T, key, value string) (raw []byte, shaHex string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "seed.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetSetting(context.Background(), key, value); err != nil {
		t.Fatal(err)
	}
	snapPath := filepath.Join(dir, "snap.db")
	if _, _, err := st.writeVerifiedSnapshot(context.Background(), snapPath); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestValidateStateURLAndConfig(t *testing.T) {
	cases := []struct {
		name      string
		url       string
		dbPath    string
		allowHTTP bool
		wantErr   bool
	}{
		{"https public", "https://state.example.com/db", "/data/numbat.db", false, false},
		{"http internal", "http://numbat-state.internal/db", "/data/numbat.db", false, false},
		{"http localhost", "http://localhost:8080/db", "/data/numbat.db", false, false},
		{"http ipv4 loopback", "http://127.0.0.1:8080/db", "/data/numbat.db", false, false},
		{"http ipv6 loopback", "http://[::1]:8080/db", "/data/numbat.db", false, false},
		{"http public rejected", "http://state.example.com/db", "/data/numbat.db", false, true},
		{"http internal suffix spoof rejected", "http://internal.example.com/db", "/data/numbat.db", false, true},
		{"http bare internal rejected", "http://.internal/db", "/data/numbat.db", false, true},
		{"http public allowed with flag", "http://state.example.com/db", "/data/numbat.db", true, false},
		{"embedded credentials rejected", "https://user:pass@state.example.com/db", "/data/numbat.db", false, true},
		{"ftp scheme rejected", "ftp://state.example.com/db", "/data/numbat.db", true, true},
		{"memory db rejected", "http://127.0.0.1:8080/db", ":memory:", false, true},
		{"uri db rejected", "http://127.0.0.1:8080/db", "file:/tmp/numbat.db", false, true},
		{"uppercase uri db rejected", "http://127.0.0.1:8080/db", "FILE:numbat.db", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewStateSyncClient(StateSyncConfig{
				Endpoint:  tc.url,
				DBPath:    tc.dbPath,
				AllowHTTP: tc.allowHTTP,
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("got err=%v, wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestStateSyncRestoreSuccessAndStaleCleanup(t *testing.T) {
	ctx := context.Background()
	raw, wantSHA := makeSampleSnapshot(t, "organisation_name", "Southern Cross Health")
	const token = "super-secret-state-token-123"
	const epoch = "epoch-0007"

	var gotAuth, gotEpoch string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		gotAuth = r.Header.Get("Authorization")
		gotEpoch = r.Header.Get(HeaderStateEpoch)
		w.Header().Set(HeaderStateSHA256, wantSHA)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	dbPath := filepath.Join(t.TempDir(), "numbat.db")
	// Leave stale files in place to verify RestoreIfExists replaces them cleanly.
	_ = os.WriteFile(dbPath, []byte("old"), 0o600)
	_ = os.WriteFile(dbPath+"-wal", []byte("stale-wal"), 0o600)
	_ = os.WriteFile(dbPath+"-shm", []byte("stale-shm"), 0o600)

	client, err := NewStateSyncClient(StateSyncConfig{
		Endpoint: srv.URL + "/db",
		DBPath:   dbPath,
		Token:    token,
		Epoch:    epoch,
	})
	if err != nil {
		t.Fatal(err)
	}
	restored, err := client.RestoreIfExists(ctx)
	if err != nil || !restored {
		t.Fatalf("RestoreIfExists() = (%v, %v), want (true, nil)", restored, err)
	}
	if gotAuth != "Bearer "+token {
		t.Fatalf("unexpected Authorization header")
	}
	if gotEpoch != epoch {
		t.Fatalf("got epoch %q, want %q", gotEpoch, epoch)
	}
	for _, suffix := range []string{"-wal", "-shm", stateRestoreSuffix} {
		if _, err := os.Stat(dbPath + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be removed, err=%v", suffix, err)
		}
	}
	if info, err := os.Stat(dbPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got err=%v mode=%v", err, info.Mode())
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	val, ok, err := st.GetSetting(ctx, "organisation_name")
	if err != nil || !ok || val != "Southern Cross Health" {
		t.Fatalf("got (%q, %v, %v), want Southern Cross Health", val, ok, err)
	}
}

func TestStateSyncRestoreNotFoundAndFailClosed(t *testing.T) {
	ctx := context.Background()
	raw, wantSHA := makeSampleSnapshot(t, "k", "v")

	t.Run("404 starts fresh", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		dbPath := filepath.Join(t.TempDir(), "numbat.db")
		client, err := NewStateSyncClient(StateSyncConfig{Endpoint: srv.URL, DBPath: dbPath})
		if err != nil {
			t.Fatal(err)
		}
		restored, err := client.RestoreIfExists(ctx)
		if err != nil || restored {
			t.Fatalf("got (%v, %v), want (false, nil)", restored, err)
		}
		if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("404 must not create local database file")
		}
	})

	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if status == http.StatusFound {
					w.Header().Set("Location", "https://attacker.example.com/db")
				}
				w.WriteHeader(status)
			}))
			defer srv.Close()

			dbPath := filepath.Join(t.TempDir(), "numbat.db")
			client, err := NewStateSyncClient(StateSyncConfig{Endpoint: srv.URL, DBPath: dbPath})
			if err != nil {
				t.Fatal(err)
			}
			restored, err := client.RestoreIfExists(ctx)
			if err == nil || restored {
				t.Fatalf("HTTP %d must fail closed, got (%v, %v)", status, restored, err)
			}
		})
	}

	t.Run("409 marks fenced", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
		}))
		defer srv.Close()

		client, err := NewStateSyncClient(StateSyncConfig{Endpoint: srv.URL, DBPath: filepath.Join(t.TempDir(), "numbat.db")})
		if err != nil {
			t.Fatal(err)
		}
		restored, err := client.RestoreIfExists(ctx)
		if !errors.Is(err, ErrStateFenced) || restored {
			t.Fatalf("got (%v, %v), want ErrStateFenced", restored, err)
		}
		if !client.StateSyncStatus().Fenced {
			t.Fatal("expected status.Fenced=true")
		}
	})

	t.Run("corrupt sqlite rejected", func(t *testing.T) {
		bad := bytes.Repeat([]byte("not-a-sqlite-database"), 20)
		badSum := sha256.Sum256(bad)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(HeaderStateSHA256, hex.EncodeToString(badSum[:]))
			_, _ = w.Write(bad)
		}))
		defer srv.Close()

		dbPath := filepath.Join(t.TempDir(), "numbat.db")
		client, err := NewStateSyncClient(StateSyncConfig{Endpoint: srv.URL, DBPath: dbPath})
		if err != nil {
			t.Fatal(err)
		}
		if restored, err := client.RestoreIfExists(ctx); err == nil || restored {
			t.Fatalf("corrupt sqlite must fail closed, got (%v, %v)", restored, err)
		}
		if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("corrupt restore must not place db file")
		}
	})

	t.Run("empty body rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		dbPath := filepath.Join(t.TempDir(), "numbat.db")
		client, err := NewStateSyncClient(StateSyncConfig{Endpoint: srv.URL, DBPath: dbPath})
		if err != nil {
			t.Fatal(err)
		}
		if restored, err := client.RestoreIfExists(ctx); err == nil || restored {
			t.Fatalf("empty body must fail closed, got (%v, %v)", restored, err)
		}
	})

	t.Run("sha256 mismatch rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(HeaderStateSHA256, strings.Repeat("0", 64))
			_, _ = w.Write(raw)
		}))
		defer srv.Close()

		dbPath := filepath.Join(t.TempDir(), "numbat.db")
		client, err := NewStateSyncClient(StateSyncConfig{Endpoint: srv.URL, DBPath: dbPath})
		if err != nil {
			t.Fatal(err)
		}
		if restored, err := client.RestoreIfExists(ctx); err == nil || restored {
			t.Fatalf("sha256 mismatch must fail closed, got (%v, %v)", restored, err)
		}
		if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("checksum mismatch must not place db file")
		}
	})

	t.Run("uppercase sha256 rejected for exact lowercase match", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(HeaderStateSHA256, strings.ToUpper(wantSHA))
			_, _ = w.Write(raw)
		}))
		defer srv.Close()

		client, err := NewStateSyncClient(StateSyncConfig{Endpoint: srv.URL, DBPath: filepath.Join(t.TempDir(), "numbat.db")})
		if err != nil {
			t.Fatal(err)
		}
		if restored, err := client.RestoreIfExists(ctx); err == nil || restored {
			t.Fatalf("uppercase sha256 must be rejected, got (%v, %v)", restored, err)
		}
	})
}

func TestStateSyncPushSkipAndFencing(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "numbat.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetSetting(ctx, "region", "ap-southeast-2"); err != nil {
		t.Fatal(err)
	}

	const token = "secret-bearer-token-value-xyz"
	const epoch = "42"
	var puts atomic.Int32
	var forceConflict atomic.Bool
	var lastLen int64
	var lastSHA, lastReason, lastEpoch, lastAuth, lastCT string
	var uploaded []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("expected PUT, got %s", r.Method)
		}
		puts.Add(1)
		if forceConflict.Load() {
			w.WriteHeader(http.StatusConflict)
			return
		}
		lastLen = r.ContentLength
		lastSHA = r.Header.Get(HeaderStateSHA256)
		lastReason = r.Header.Get(HeaderStateSyncReason)
		lastEpoch = r.Header.Get(HeaderStateEpoch)
		lastAuth = r.Header.Get("Authorization")
		lastCT = r.Header.Get("Content-Type")
		var err error
		uploaded, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upload: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	client, err := NewStateSyncClient(StateSyncConfig{
		Endpoint: srv.URL + "/db",
		DBPath:   dbPath,
		Token:    token,
		Epoch:    epoch,
	})
	if err != nil {
		t.Fatal(err)
	}

	pushed, err := client.Push(ctx, st, "periodic")
	if err != nil || !pushed {
		t.Fatalf("first Push() = (%v, %v), want (true, nil)", pushed, err)
	}
	if lastLen <= 0 || lastLen != int64(len(uploaded)) {
		t.Fatalf("expected explicit Content-Length=%d matching uploaded %d", lastLen, len(uploaded))
	}
	sum := sha256.Sum256(uploaded)
	wantSHA := hex.EncodeToString(sum[:])
	if lastSHA != wantSHA {
		t.Fatalf("X-Numbat-Sha256 = %q, want %q", lastSHA, wantSHA)
	}
	if lastReason != "periodic" || lastEpoch != epoch || lastAuth != "Bearer "+token || lastCT != "application/octet-stream" {
		t.Fatalf("unexpected headers: reason=%q epoch=%q ct=%q authSet=%v", lastReason, lastEpoch, lastCT, lastAuth != "")
	}

	// Verify the uploaded snapshot is a readable SQLite database with the setting.
	checkPath := filepath.Join(t.TempDir(), "uploaded.db")
	if err := os.WriteFile(checkPath, uploaded, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(checkPath)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok, err := reopened.GetSetting(ctx, "region"); err != nil || !ok || v != "ap-southeast-2" {
		_ = reopened.Close()
		t.Fatalf("uploaded snapshot missing setting: (%q, %v, %v)", v, ok, err)
	}
	_ = reopened.Close()

	// Unchanged DB must skip periodic push.
	pushed, err = client.Push(ctx, st, "periodic")
	if err != nil || pushed || puts.Load() != 1 {
		t.Fatalf("unchanged periodic Push() = (%v, %v) puts=%d, want (false, nil) puts=1", pushed, err, puts.Load())
	}

	// Shutdown push must always upload even if unchanged.
	pushed, err = client.Push(ctx, st, "shutdown")
	if err != nil || !pushed || puts.Load() != 2 || lastReason != "shutdown" {
		t.Fatalf("shutdown Push() = (%v, %v) puts=%d reason=%q", pushed, err, puts.Load(), lastReason)
	}

	// 409 Conflict must return ErrStateFenced and stop further uploads.
	forceConflict.Store(true)
	if err := st.SetSetting(ctx, "region", "ap-southeast-4"); err != nil {
		t.Fatal(err)
	}
	pushed, err = client.Push(ctx, st, "periodic")
	if !errors.Is(err, ErrStateFenced) || pushed {
		t.Fatalf("got (%v, %v), want ErrStateFenced", pushed, err)
	}
	if !client.StateSyncStatus().Fenced {
		t.Fatal("expected Fenced=true")
	}
	countAfterFence := puts.Load()
	if pushed, err = client.Push(ctx, st, "shutdown"); !errors.Is(err, ErrStateFenced) || pushed || puts.Load() != countAfterFence {
		t.Fatalf("fenced client must not upload again: pushed=%v err=%v puts=%d", pushed, err, puts.Load())
	}
}

type failingRoundTripper struct {
	err error
}

func (f failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

func TestStateSyncNeverLeaksBearerTokenInErrors(t *testing.T) {
	const token = "ultra-secret-bearer-token-987654"
	client, err := NewStateSyncClient(StateSyncConfig{
		Endpoint: "https://state.example.com/db?sig=should-not-leak",
		DBPath:   filepath.Join(t.TempDir(), "numbat.db"),
		Token:    token,
		HTTPClient: &http.Client{
			Transport: failingRoundTripper{
				err: errors.New("dial failed with header Authorization: Bearer " + token),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = client.RestoreIfExists(context.Background())
	if err == nil {
		t.Fatal("expected transport error")
	}
	if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "should-not-leak") {
		t.Fatalf("secret leaked in error: %v", err)
	}
	if status := client.StateSyncStatus(); strings.Contains(status.LastError, token) {
		t.Fatalf("secret leaked in status: %s", status.LastError)
	}
}
