package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// ErrNotConnected means that nobody has connected any of these services.
var ErrNotConnected = errors.New("no cloud service is connected. The guide to configuration says how")

// Config says which services are connected.
type Config struct {
	Azure     AzureConfig
	DevOps    DevOpsConfig
	Atlassian AtlassianConfig
}

// source is a service that Numbat knows how to read.
type source struct {
	id, name  string
	connected func(Config) bool
	read      func(context.Context, *Connector) (*Snapshot, error)
	sample    func(time.Time) *Snapshot
}

var sources = []source{
	{Azure, "Azure", func(c Config) bool { return c.Azure.configured() }, func(ctx context.Context, c *Connector) (*Snapshot, error) {
		ask, err := c.config.Azure.querier(ctx, c.client)
		if err != nil {
			return nil, err
		}
		return readAzure(ctx, ask, c.now())
	}, sampleAzure},
	{DevOps, "Azure DevOps", func(c Config) bool { return c.DevOps.connected() }, func(ctx context.Context, c *Connector) (*Snapshot, error) {
		return readDevOps(ctx, c.client, c.config.DevOps, c.now())
	}, sampleDevOps},
	{Atlassian, "Jira and Confluence", func(c Config) bool { return c.Atlassian.Site != "" }, func(ctx context.Context, c *Connector) (*Snapshot, error) {
		return readAtlassian(ctx, c.client, c.config.Atlassian.Site, c.now())
	}, sampleAtlassian},
}

// Connector reads the services that somebody has connected, and keeps what it found.
type Connector struct {
	store  *store.Store
	client *http.Client
	config Config
	sample bool
	now    func() time.Time

	mu      sync.Mutex // one reading at a time
	stateMu sync.Mutex
	failed  map[string]string
}

// NewConnector connects the services that have been configured.
func NewConnector(st *store.Store, config Config) *Connector {
	client := &http.Client{Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Connector{store: st, config: config, client: client, now: time.Now, failed: map[string]string{}}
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
func (c *Connector) Live() bool {
	return !c.sample && slices.ContainsFunc(sources, func(s source) bool { return s.connected(c.config) })
}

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
	out := make([]Service, 0, len(sources))
	for _, src := range sources {
		s := Service{ID: src.id, Name: src.name, Connected: c.sample || src.connected(c.config)}
		if c.sample {
			s.Snapshot = src.sample(c.now())
			out = append(out, s)
			continue
		}
		raw, err := c.store.CloudSnapshot(ctx, src.id)
		if err != nil {
			return nil, err
		}
		if raw != "" {
			var snap Snapshot
			if err := json.Unmarshal([]byte(raw), &snap); err != nil {
				return nil, err
			}
			s.Snapshot = &snap
		}
		c.stateMu.Lock()
		s.Problem = c.failed[src.id]
		c.stateMu.Unlock()
		out = append(out, s)
	}
	return out, nil
}

// Sync reads every connected service again. If one fails, what was found in it before is kept, and the others are still read.
func (c *Connector) Sync(ctx context.Context) error {
	if c.sample {
		return nil
	}
	if !c.Live() {
		return ErrNotConnected
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var failed []error
	for _, src := range sources {
		if !src.connected(c.config) {
			continue
		}
		err := c.syncOne(ctx, src)
		c.stateMu.Lock()
		delete(c.failed, src.id)
		if err != nil {
			c.failed[src.id] = err.Error()
			failed = append(failed, fmt.Errorf("%s: %w", src.name, err))
		}
		c.stateMu.Unlock()
	}
	return errors.Join(failed...)
}

func (c *Connector) syncOne(ctx context.Context, src source) error {
	snap, err := src.read(ctx, c)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	return c.store.SaveCloudSnapshot(ctx, src.id, snap.SyncedAt, string(raw))
}
