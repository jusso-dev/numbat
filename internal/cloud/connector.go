package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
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
	target    func(Config) string // what it is connected to. Results of another tenant or site say nothing about this one
	read      func(context.Context, *Connector) (*Snapshot, error)
	sample    func(time.Time) *Snapshot
}

var sources = []source{
	{Azure, "Azure", func(c Config) bool { return c.Azure.configured() }, func(c Config) string { return c.Azure.TenantID }, func(ctx context.Context, c *Connector) (*Snapshot, error) {
		ask, err := c.config.Azure.querier(ctx, c.client)
		if err != nil {
			return nil, err
		}
		return readAzure(ctx, ask, c.now())
	}, sampleAzure},
	{DevOps, "Azure DevOps", func(c Config) bool { return c.DevOps.connected() }, func(c Config) string { return c.DevOps.Organisation }, func(ctx context.Context, c *Connector) (*Snapshot, error) {
		return readDevOps(ctx, c.client, c.config.DevOps, c.now())
	}, sampleDevOps},
	{Atlassian, "Jira and Confluence", func(c Config) bool { return c.Atlassian.Site != "" }, func(c Config) string { return c.Atlassian.Site }, func(ctx context.Context, c *Connector) (*Snapshot, error) {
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
	tried   map[string]time.Time
}

// NewConnector connects the services that have been configured.
func NewConnector(st *store.Store, config Config) *Connector {
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Connector{store: st, config: config, client: client, now: time.Now, failed: map[string]string{}, tried: map[string]time.Time{}}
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

// LiveTarget describes a configured live cloud service host without exposing credentials.
type LiveTarget struct {
	ID    string
	Name  string
	Hosts []string
}

// LiveTargets reports remote hosts for each configured live cloud service.
// It returns nil for a nil Connector or when sample mode is active.
func (c *Connector) LiveTargets() []LiveTarget {
	if c == nil || c.sample {
		return nil
	}
	var out []LiveTarget
	if c.config.Azure.configured() {
		out = append(out, LiveTarget{
			ID:    Azure,
			Name:  "Azure",
			Hosts: []string{targetHost(c.config.Azure.ManagementURL, "management.azure.com")},
		})
	}
	if c.config.DevOps.connected() {
		out = append(out, LiveTarget{
			ID:    DevOps,
			Name:  "Azure DevOps",
			Hosts: []string{targetHost(c.config.DevOps.BaseURL, "dev.azure.com")},
		})
	}
	if c.config.Atlassian.Site != "" {
		if host := targetHost(c.config.Atlassian.Site, ""); host != "" {
			out = append(out, LiveTarget{
				ID:    Atlassian,
				Name:  "Jira and Confluence",
				Hosts: []string{host},
			})
		}
	}
	return out
}

func targetHost(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return fallback
	}
	return strings.ToLower(u.Hostname())
}

// Live reports whether there is anything real to read.
func (c *Connector) Live() bool {
	return !c.sample && slices.ContainsFunc(sources, func(s source) bool { return s.connected(c.config) })
}

// Refresh reads the services that were last tried longer ago than this. One that keeps failing is not tried more often, and does
// not make the others be read again.
func (c *Connector) Refresh(ctx context.Context, now time.Time, every time.Duration) error {
	services, err := c.Services(ctx)
	if err != nil {
		return err
	}
	return c.sync(ctx, func(id string) bool {
		i := slices.IndexFunc(services, func(s Service) bool { return s.ID == id })
		read := i >= 0 && services[i].Snapshot != nil && now.Sub(services[i].Snapshot.SyncedAt) < every
		c.stateMu.Lock()
		defer c.stateMu.Unlock()
		return !read && now.Sub(c.tried[id]) >= every/4
	})
}

// Connected lists the services that somebody has connected. It has none without a Connector.
func (c *Connector) Connected(ctx context.Context) ([]Service, error) {
	if c == nil {
		return nil, nil
	}
	all, err := c.Services(ctx)
	return slices.DeleteFunc(all, func(s Service) bool { return !s.Connected }), err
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
			if snap.Target == src.target(c.config) {
				s.Snapshot = &snap
			}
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
	return c.sync(ctx, func(string) bool { return true })
}

// ErrPartly means that a service was read, and some of it was not.
var ErrPartly = errors.New("some of it could not be read")

// longest is how long reading one service may take.
const longest = 10 * time.Minute

func (c *Connector) sync(ctx context.Context, wanted func(id string) bool) error {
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
		if !src.connected(c.config) || !wanted(src.id) {
			continue
		}
		limited, cancel := context.WithTimeout(ctx, longest)
		err := c.syncOne(limited, src)
		cancel()
		c.stateMu.Lock()
		c.tried[src.id] = c.now()
		delete(c.failed, src.id)
		if err != nil {
			if !errors.Is(err, ErrPartly) {
				c.failed[src.id] = err.Error()
			}
			failed = append(failed, fmt.Errorf("%s: %w", src.name, err))
		}
		c.stateMu.Unlock()
	}
	return errors.Join(failed...)
}

func (c *Connector) syncOne(ctx context.Context, src source) error {
	snap, err := src.read(ctx, c)
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("it took too long")
	}
	if err != nil {
		return err
	}
	snap.Target = src.target(c.config)
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if err := c.store.SaveCloudSnapshot(ctx, src.id, snap.SyncedAt, string(raw)); err != nil {
		return err
	}
	if len(snap.Unread) > 0 {
		return fmt.Errorf("%w: %s", ErrPartly, strings.Join(slices.Sorted(maps.Keys(snap.Unread)), ", "))
	}
	return nil
}
