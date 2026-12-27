package attackpath

import (
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestClosedPortsLoseTheirPath(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	scan := func(when time.Time, findings ...store.ScanFinding) store.ScanRun {
		return store.ScanRun{ScanType: "external", Target: "portal.example.org", CompletedAt: when, Findings: findings}
	}
	rdp := store.ScanFinding{Severity: "high", Category: "port", Title: "Remote Desktop (RDP) is open to the internet", Port: 3389}
	dev := store.Device{ID: "d", Hostname: "SYD-01", OS: "windows"}
	withPort := Analyze(Input{Devices: []store.Device{dev}, Scans: []store.ScanRun{scan(at, rdp)}})
	closed := Analyze(Input{Devices: []store.Device{dev}, Scans: []store.ScanRun{scan(at, rdp), scan(at.Add(time.Hour))}})
	if len(withPort.Paths) != len(closed.Paths)+1 {
		t.Fatalf("closing the port should remove its path: %d paths before, %d after", len(withPort.Paths), len(closed.Paths))
	}
}

func TestAServiceWithNoPasswordIsSaidSo(t *testing.T) {
	open := map[string]any{"no_password": true}
	lan := store.ScanRun{ID: "l", ScanType: "lan", Target: "10.0.0.0/24", Findings: []store.ScanFinding{
		{Host: "10.0.0.9", Port: 22, Severity: "info", Title: "It offers SSH"},
		{Host: "10.0.0.9", Port: 6379, Severity: "high", Title: "Redis has no password", Metadata: open},
		{Host: "10.0.0.5", Port: 5432, Severity: "medium", Title: "PostgreSQL can be reached"},
		{Host: "10.0.0.5", Port: 27017, Severity: "high", Title: "MongoDB has no password", Metadata: open},
	}}
	outside := store.ScanRun{ID: "x", ScanType: "external", Target: "api.example.gov.au", Findings: []store.ScanFinding{
		{Category: "port", Port: 2375, Severity: "critical", Title: "Docker without encryption is open to the internet"},
		{Category: "port", Port: 9200, Severity: "critical", Title: "Elasticsearch is open to the internet", Metadata: open},
	}}
	db := store.Device{ID: "d", Hostname: "DB-01", OS: "linux", IPAddress: "10.0.0.5", LastSeenAt: time.Now(), SecurityPosture: protocol.SecurityPosture{FirewallEnabled: true, ListeningPorts: []protocol.ListeningService{
		{Port: 5432, Protocol: "tcp", BindAddress: "0.0.0.0", Exposure: "all_interfaces"}, {Port: 27017, Protocol: "tcp", BindAddress: "0.0.0.0", Exposure: "all_interfaces"}}}}
	paths := map[string]DiscoveredPath{}
	for _, p := range Analyze(Input{Devices: []store.Device{db}, Scans: []store.ScanRun{lan, outside}}).Paths {
		paths[p.ID] = p
	}
	for id, want := range map[string]string{
		"AP-SHADOW-LAN-10-0-0-9":    "Redis has no password",
		"AP-LAN-DB-DB-01":           "MongoDB has no password, so they are in straight away.",
		"AP-NET-API-EXAMPLE-GOV-AU": "Elasticsearch has no password, so the attacker is in straight away.",
	} {
		p, ok := paths[id]
		if !ok {
			t.Errorf("%s was not found", id)
			continue
		}
		if !strings.Contains(strings.Join(p.Steps, " "), want) || (p.Severity != "high" && p.Severity != "critical") {
			t.Errorf("%s (%s) does not say %q: %v", id, p.Severity, want, p.Steps)
		}
	}
}

func TestAScanIsNotBlamedOnAnotherSite(t *testing.T) {
	scan := store.ScanRun{ID: "l", ScanType: "lan", Target: "192.168.1.0/24", Findings: []store.ScanFinding{{Host: "192.168.1.9", Port: 27017, Severity: "high", Title: "MongoDB has no password", Metadata: map[string]any{"no_password": true}}}}
	server := func(id, serial string) store.Device {
		return store.Device{ID: id, Hostname: id, OS: "linux", IPAddress: "192.168.1.9", LastSeenAt: time.Now(), Hardware: protocol.HardwareInfo{SerialNumber: serial, CPU: "x"}, SecurityPosture: protocol.SecurityPosture{
			FirewallEnabled: true, ListeningPorts: []protocol.ListeningService{{Port: 27017, Protocol: "tcp", BindAddress: "0.0.0.0", Exposure: "all_interfaces"}}}}
	}
	paths := func(devices ...store.Device) (n int) {
		for _, p := range Analyze(Input{Devices: devices, Scans: []store.ScanRun{scan}}).Paths {
			if strings.HasPrefix(p.ID, "AP-LAN-DB-") {
				n++
			}
		}
		return n
	}
	if n := paths(server("SYD", "1")); n != 1 {
		t.Errorf("one server with this address: %d paths", n)
	}
	if n := paths(server("SYD", "1"), server("PER", "2")); n != 0 {
		t.Errorf("nobody knows which of the two it was, and there are %d paths", n)
	}
	if n := paths(server("SYD", "1"), server("SYD-again", "1")); n != 2 {
		t.Errorf("one computer that enrolled twice is one computer: %d paths", n)
	}
}
