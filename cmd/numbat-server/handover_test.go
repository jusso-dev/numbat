package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

func TestANewServerWaitsForTheOldOneToStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "numbat.db")
	old, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()

	type result struct {
		st  *store.Store
		err error
	}
	done := make(chan result, 1)
	go func() {
		st, err := openDatabase(context.Background(), path, addr, time.Minute, 50*time.Millisecond)
		done <- result{st, err}
	}()

	// The platform only stops the old server once the new one answers, so it has to answer while it waits.
	status := func(p string) int {
		for range 100 {
			resp, err := http.Get("http://" + addr + p)
			if err == nil {
				_ = resp.Body.Close()
				return resp.StatusCode
			}
			time.Sleep(50 * time.Millisecond)
		}
		return 0
	}
	if got := status("/api/v1/health"); got != http.StatusOK {
		t.Fatalf("health check answered %d", got)
	}
	if got := status("/api/v1/devices"); got != http.StatusServiceUnavailable {
		t.Fatalf("a request that cannot be served yet got %d", got)
	}
	_ = old.Close()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.st.Close()
	if l, err := net.Listen("tcp", addr); err != nil {
		t.Fatalf("still holding the port the real server needs: %v", err)
	} else {
		_ = l.Close()
	}
	if _, err := openDatabase(context.Background(), path, "127.0.0.1:0", 100*time.Millisecond, 10*time.Millisecond); !errors.Is(err, store.ErrInUse) {
		t.Fatalf("should give up in the end: %v", err)
	}
}
