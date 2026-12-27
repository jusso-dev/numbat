package api

import (
	"context"
	"fmt"
	"net/url"
	"slices"

	"github.com/jusso-dev/numbat/internal/feeds"
)

// connection is another system that Numbat is set up to contact, and what it tells that system.
type connection struct {
	Hosts   []string `json:"hosts"`
	Purpose string   `json:"purpose"`
	Sends   string   `json:"sends"`
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw
	}
	return u.Hostname()
}

// connections lists everything Numbat contacts by itself. It is worked out from the live configuration, so
// that a security reviewer can compare it with firewall logs.
func (s *Server) connections(ctx context.Context) ([]connection, error) {
	out := []connection{}
	if s.deps.Auth.LocalDemoEnabled() {
		return out, nil
	}
	if host := s.deps.Auth.SignInHost(); host != "" {
		out = append(out, connection{[]string{host}, "Sign-in with Microsoft Entra ID", "A one-time sign-in code"})
	}
	if status := s.deps.M365.Status(); s.deps.M365.Live() {
		hosts := []string{}
		for _, key := range []string{"graph_base_url", "defender_base_url"} {
			if base, _ := status[key].(string); base != "" {
				hosts = append(hosts, hostOf(base))
			}
		}
		out = append(out, connection{hosts, "Reading Microsoft 365 settings", "Read requests only"})
	}
	for _, t := range s.deps.Cloud.LiveTargets() {
		if len(t.Hosts) > 0 {
			out = append(out, connection{t.Hosts, "Reading " + t.Name + " settings", "Read requests only"})
		}
	}
	if s.deps.OnlineFeeds {
		out = append(out, connection{
			feeds.DefaultEndpoints.Hosts(),
			"Vulnerability data, once a day", "The same fixed list of products from every Numbat server, whatever you have installed",
		})
	}
	channels, err := s.deps.Store.ListAlertChannels(ctx)
	if err != nil {
		return nil, err
	}
	for _, ch := range channels {
		if ch.Enabled && ch.URL != "" {
			out = append(out, connection{[]string{hostOf(ch.URL)}, "Alerts to " + ch.Name, "The text of each alert, which can name endpoints and vulnerabilities"})
		}
	}
	configs, err := s.deps.Store.ListPSAConfigs(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range configs {
		if c.Enabled && c.URL != "" {
			out = append(out, connection{[]string{hostOf(c.URL)}, "Tickets in " + c.Name, "Details of each failed Auto-Heal task, including the endpoint's name"})
		}
	}
	schedules, err := s.deps.Store.ListScanSchedules(ctx)
	if err != nil {
		return nil, err
	}
	targets := []string{}
	for _, sch := range schedules {
		if sch.Enabled && !slices.Contains(targets, hostOf(sch.Target)) {
			targets = append(targets, hostOf(sch.Target))
		}
	}
	if len(targets) > 0 {
		out = append(out, connection{targets, fmt.Sprintf("Scheduled scans of %d of your own systems", len(targets)), "Scan traffic"})
	}
	return out, nil
}
