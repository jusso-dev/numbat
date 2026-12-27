package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// ErrNotConnected means that nobody has connected any of these services.
var ErrNotConnected = errors.New("no cloud service is connected. The guide to configuration says how")

// Connector reads the services that somebody has connected, and keeps what it found.
type Connector struct {
	store  *store.Store
	client *http.Client
	azure  AzureConfig
	sample bool
	now    func() time.Time

	mu      sync.Mutex // one reading at a time
	stateMu sync.Mutex
	failed  map[string]string
}

// NewConnector connects Azure, if it has a sign-in.
func NewConnector(st *store.Store, azure AzureConfig) *Connector {
	return &Connector{store: st, azure: azure, client: &http.Client{Timeout: time.Minute}, now: time.Now, failed: map[string]string{}}
}

// UseSample shows the sample organisation, and never connects to anything.
func (c *Connector) UseSample() { c.sample = true }

// Service is one of the services that Numbat can check.
type Service struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Connected bool   `json:"connected"`
	// Problem says why the last reading failed. The snapshot is then from before that.
	Problem  string    `json:"problem,omitempty"`
	Snapshot *Snapshot `json:"snapshot"`
}

// Live reports whether there is anything real to read.
func (c *Connector) Live() bool { return !c.sample && c.azure.configured() }

// Due reports whether a service was last read longer ago than this.
func (c *Connector) Due(ctx context.Context, now time.Time, every time.Duration) bool {
	services, err := c.Services(ctx)
	if err != nil {
		return true
	}
	for _, s := range services {
		if s.Connected && (s.Snapshot == nil || now.Sub(s.Snapshot.SyncedAt) >= every) {
			return true
		}
	}
	return false
}

// Services lists every service, with what was found the last time.
func (c *Connector) Services(ctx context.Context) ([]Service, error) {
	azure := Service{ID: Azure, Name: "Azure", Connected: c.sample || c.azure.configured()}
	if c.sample {
		azure.Snapshot = sampleAzure(c.now())
		return []Service{azure}, nil
	}
	raw, err := c.store.CloudSnapshot(ctx, Azure)
	if err != nil {
		return nil, err
	}
	if raw != "" {
		var snap Snapshot
		if err := json.Unmarshal([]byte(raw), &snap); err != nil {
			return nil, err
		}
		azure.Snapshot = &snap
	}
	c.stateMu.Lock()
	azure.Problem = c.failed[Azure]
	c.stateMu.Unlock()
	return []Service{azure}, nil
}

// Sync reads every connected service again. If that fails, what was found before is kept.
func (c *Connector) Sync(ctx context.Context) error {
	if c.sample {
		return nil
	}
	if !c.azure.configured() {
		return ErrNotConnected
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.syncAzure(ctx)
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	delete(c.failed, Azure)
	if err != nil {
		c.failed[Azure] = err.Error()
	}
	return err
}

func (c *Connector) syncAzure(ctx context.Context) error {
	ask, err := c.azure.querier(ctx, c.client)
	if err != nil {
		return err
	}
	snap, err := readAzure(ctx, ask, c.now())
	if err != nil {
		return err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	return c.store.SaveCloudSnapshot(ctx, Azure, snap.SyncedAt, string(raw))
}
