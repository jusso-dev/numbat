// Package scanner looks at an organisation's own systems the way an attacker would: from the internet, across
// the local network, and through a website. Every check only reads.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jusso-dev/numbat/internal/store"
)

// Resolver is the part of net.Resolver that scans use. Tests give their own.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
}

// target is a host whose address is looked up once. Every connection goes to that address, so the name cannot
// be pointed somewhere else halfway through a scan.
type target struct{ host, ip string }

func resolve(ctx context.Context, host string, r Resolver) (target, error) {
	if !validHost(host) {
		return target{}, fmt.Errorf("%q is not a host name or address", host)
	}
	t := target{host: host, ip: host}
	if net.ParseIP(host) == nil {
		if r == nil {
			r = net.DefaultResolver
		}
		addresses, err := r.LookupHost(ctx, host)
		var notFound *net.DNSError
		switch {
		case errors.As(err, &notFound) && notFound.IsNotFound:
			return target{}, fmt.Errorf("DNS has no address for %s; check the name", host)
		case err != nil:
			return target{}, fmt.Errorf("the address of %s could not be looked up: %w", host, err)
		case len(addresses) == 0:
			return target{}, fmt.Errorf("DNS has no address for %s; check the name", host)
		}
		t.ip = addresses[0]
		for _, a := range addresses { // not every server can reach IPv6
			if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
				t.ip = a
				break
			}
		}
	}
	// Cloud platforms answer on link-local addresses with credentials for the server itself.
	if ip := net.ParseIP(t.ip); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()) {
		return target{}, fmt.Errorf("%s is not an address Numbat will scan", t.ip)
	}
	return t, nil
}

func (t target) address(port int) string { return net.JoinHostPort(t.ip, strconv.Itoa(port)) }

// client makes requests to the target only. It follows redirects that stay on the target, and stops at the
// first one that leaves, so another organisation's website is never what gets checked.
func (t target) client(timeout time.Duration, transport *http.Transport) *http.Client {
	transport = transport.Clone()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(host, t.host) {
			return nil, fmt.Errorf("%s is not the target", host)
		}
		d := net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, network, net.JoinHostPort(t.ip, port))
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(next *http.Request, before []*http.Request) error {
			if len(before) >= 5 || !strings.EqualFold(next.URL.Hostname(), t.host) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// about is the service a finding is about.
type about struct {
	host     string
	port     int
	protocol string
	category string
}

// found describes a problem. The title says what is wrong, and stays the same from one scan to the next, so that
// comparing two scans only shows real changes. Anything that varies belongs in the detail or evidence.
func (a about) found(severity, title, detail, evidence, fix string) store.ScanFinding {
	return store.ScanFinding{
		ID: uuid.NewString(), Severity: severity, Category: a.category, Title: title, Description: detail,
		Evidence: evidence, Remediation: fix, Host: a.host, Port: a.port, Protocol: a.protocol,
	}
}

// unfinished reports a scan that was cut short. What it did not get to must not look like it was fine.
func unfinished(ctx context.Context) error {
	if ctx.Err() != nil {
		return errors.New("the scan ran out of time before it finished, so its results were not kept")
	}
	return nil
}

// CleanTarget puts a target in the form scans are stored under, so that a schedule, its scans and a collector's
// results all count as the same target. It refuses what could never be scanned.
func CleanTarget(kind, target string) (string, error) {
	switch kind {
	case "external":
		host := cleanHost(target)
		if !validHost(host) {
			return "", fmt.Errorf("%q is not a host name or address", strings.TrimSpace(target))
		}
		return host, nil
	case "lan":
		_, network, err := expandTargetHosts(target)
		return network, err
	case "owasp":
		u, err := siteURL(target)
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(u.String(), "/"), nil
	}
	return "", fmt.Errorf("there is no %q scan", kind)
}

func validHost(host string) bool {
	return host != "" && len(host) <= 253 && !strings.ContainsAny(host, " @?#%\\/")
}

func cleanHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			return u.Hostname()
		}
	}
	s, _, _ = strings.Cut(s, "/")
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.TrimSuffix(s, ".")
}

// finish fills in what every kind of scan records.
func finish(kind, target, collector string, started time.Time, summary map[string]any, findings []store.ScanFinding) *store.ScanRun {
	if collector == "" {
		collector = "numbat-server"
	}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		n := 0
		for _, f := range findings {
			if f.Severity == sev {
				n++
			}
		}
		summary[sev] = n
	}
	return &store.ScanRun{
		ID: uuid.NewString(), ScanType: kind, Target: target, CollectorName: collector, Status: "completed",
		StartedAt: started, CompletedAt: time.Now().UTC(), Summary: summary, Findings: findings,
	}
}
