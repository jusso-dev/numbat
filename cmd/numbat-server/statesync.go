package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/outbound"
	"github.com/jusso-dev/numbat/internal/store"
)

const (
	stateShutdownTimeout  = 15 * time.Second
	stateShutdownAttempts = 3
)

// stateSyncConfigFromEnv returns (nil, 0, nil) when NUMBAT_STATE_URL is empty, keeping local
// and single-disk deployments completely unaffected.
func stateSyncConfigFromEnv(dbPath, caCert string) (*store.StateSyncClient, time.Duration, error) {
	rawURL := strings.TrimSpace(os.Getenv("NUMBAT_STATE_URL"))
	if rawURL == "" {
		return nil, 0, nil
	}
	interval := store.DefaultStateSyncInterval
	if rawInterval := strings.TrimSpace(os.Getenv("NUMBAT_STATE_SYNC_INTERVAL")); rawInterval != "" {
		parsed, err := time.ParseDuration(rawInterval)
		if err != nil {
			return nil, 0, fmt.Errorf("NUMBAT_STATE_SYNC_INTERVAL: %w", err)
		}
		if parsed < store.MinStateSyncInterval {
			return nil, 0, fmt.Errorf("NUMBAT_STATE_SYNC_INTERVAL must be at least %s", store.MinStateSyncInterval)
		}
		interval = parsed
	}
	httpClient, err := outbound.Client(caCert, 2*time.Minute)
	if err != nil {
		return nil, 0, fmt.Errorf("NUMBAT_CA_CERT: %w", err)
	}
	client, err := store.NewStateSyncClient(store.StateSyncConfig{
		Endpoint:   rawURL,
		DBPath:     dbPath,
		Token:      os.Getenv("NUMBAT_STATE_TOKEN"),
		Epoch:      os.Getenv("NUMBAT_STATE_EPOCH"),
		AllowHTTP:  envBool("NUMBAT_STATE_ALLOW_HTTP", false),
		HTTPClient: httpClient,
	})
	if err != nil {
		return nil, 0, err
	}
	return client, interval, nil
}

func runStateSyncLoop(ctx context.Context, client *store.StateSyncClient, st *store.Store, interval time.Duration, onFenced func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			uploaded, err := client.Push(ctx, st, "periodic")
			if errors.Is(err, store.ErrStateFenced) {
				log.Printf("remote state fenced this server due to a stale epoch; shutting down to prevent split-brain writes")
				if onFenced != nil {
					onFenced()
				}
				return
			}
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Printf("state sync: %v", err)
				continue
			}
			if uploaded {
				s := client.StateSyncStatus()
				log.Printf("state sync: uploaded %d bytes (sha256=%.12s)", s.LastSizeBytes, s.LastSHA256)
			}
		}
	}
}

func flushStateOnShutdown(client *store.StateSyncClient, st *store.Store) error {
	if client == nil {
		return nil
	}
	if client.StateSyncStatus().Fenced {
		return store.ErrStateFenced
	}
	ctx, cancel := context.WithTimeout(context.Background(), stateShutdownTimeout)
	defer cancel()

	var lastErr error
	for attempt := 1; attempt <= stateShutdownAttempts; attempt++ {
		_, err := client.Push(ctx, st, "shutdown")
		if err == nil {
			s := client.StateSyncStatus()
			log.Printf("state sync: final shutdown snapshot uploaded (%d bytes, sha256=%.12s)", s.LastSizeBytes, s.LastSHA256)
			return nil
		}
		if errors.Is(err, store.ErrStateFenced) {
			log.Printf("remote state fenced this server during shutdown; refusing to overwrite newer state")
			return err
		}
		lastErr = err
		if attempt < stateShutdownAttempts {
			log.Printf("state sync: shutdown upload attempt %d/%d failed: %v", attempt, stateShutdownAttempts, err)
			wait := time.Duration(attempt) * 500 * time.Millisecond
			select {
			case <-ctx.Done():
				return lastErr
			case <-time.After(wait):
			}
		}
	}
	return lastErr
}
