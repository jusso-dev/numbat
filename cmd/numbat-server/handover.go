package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// openDatabase opens the database, waiting for another server to let go of it.
//
// During an upgrade, platforms such as Azure Container Apps start the new version and only stop the old one
// once the new one says it is healthy. Until then the old one still has the database. So while it waits, this
// answers health checks on addr, and tells everybody else to try again shortly.
func openDatabase(ctx context.Context, path, addr string, patience, retry time.Duration) (*store.Store, error) {
	st, err := store.Open(path)
	if !errors.Is(err, store.ErrInUse) {
		return st, err
	}
	log.Printf("%v. Waiting up to %s for it to stop", err, patience)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"waiting","service":"numbat-server"}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "Numbat is being upgraded. Try again in a few seconds.", http.StatusServiceUnavailable)
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		// On one machine the old server may still have the port. That is fine, because it is answering.
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("waiting without answering health checks: %v", err)
		}
	}()
	defer func() {
		_ = srv.Close()
		<-stopped
	}()

	deadline := time.Now().Add(patience)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retry):
		}
		st, err := store.Open(path)
		if err == nil {
			log.Printf("the other server has stopped, so this one is taking over")
			return st, nil
		}
		if !errors.Is(err, store.ErrInUse) || time.Now().After(deadline) {
			return nil, err
		}
	}
}
