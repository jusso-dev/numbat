package attackpath

import (
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// windowsOnly matches what does not exist on Linux or macOS.
var windowsOnly = regexp.MustCompile(`(?i)[^."]*\b(windows|lsass|smb\w*|bitlocker|laps|winget|office macros|controlled folder|attack surface reduction|asr|tamper protection|NT AUTHORITY)\b[^."]*`)

func TestLinuxAndMacPathsDoNotTalkAboutWindows(t *testing.T) {
	for _, os := range []struct{ os, name, build string }{{"linux", "Ubuntu 24.04.5 LTS", "6.8.0-147-generic"}, {"darwin", "macOS", "26A1"}} {
		var devices []store.Device
		var findings []store.VulnFinding
		for i, id := range []string{"a", "b"} {
			// Everything that can be wrong is.
			devices = append(devices, store.Device{
				ID: id, Hostname: "host-" + id, OS: os.os, OSName: os.name, OSBuild: os.build, Criticality: "critical", InternetFacing: i == 0,
				LocalAdmins: []string{"alice", "bob", "carol", "deploy-svc"}, LastSeenAt: time.Now().Add(-40 * 24 * time.Hour), IPAddress: "10.0.0." + id,
				Hardware: protocol.HardwareInfo{Model: "x"},
				Software: []protocol.SoftwareItem{{Name: "Tomcat", Version: "7.0.1", EndOfLife: true}},
				SecurityPosture: protocol.SecurityPosture{AVProduct: "Microsoft Defender for Endpoint", OSCriticalPending: 2, ListeningPorts: []protocol.ListeningService{
					{Port: 22, Protocol: "tcp", BindAddress: "0.0.0.0", ProcessName: "sshd", Exposure: "all_interfaces"}, {Port: 5432, Protocol: "tcp", BindAddress: "0.0.0.0", ProcessName: "postgres", Exposure: "all_interfaces"}}},
			})
			findings = append(findings, store.VulnFinding{ID: "f" + id, DeviceID: id, DeviceOS: os.os, Hostname: "host-" + id, CVEID: "CVE-1", SoftwareName: "openssh", InstalledVersion: "1:9.6p1-3", UpdateTo: "1:9.6p1-4",
				FixedVersion: "1:9.6p1-4", CVSSScore: 9.8, CVSSVector: anyone, InKEV: true, RiskTier: "extreme", RealRiskScore: 95, Status: "open"})
		}
		res := Analyze(Input{Devices: devices, Findings: findings})
		if len(res.Paths) < 6 {
			t.Errorf("%s: only %d paths, so this says little", os.os, len(res.Paths))
		}
		for _, p := range res.Paths {
			p.DefenderKQL = "" // it can look at every platform
			raw, _ := json.Marshal(p)
			for _, found := range windowsOnly.FindAllString(string(raw), -1) {
				t.Errorf("%s: %s: %s", os.os, p.ID, found)
			}
			for _, a := range p.BreakTheChain {
				if a.AutoHealReady || a.BenchmarkFixID != "" {
					t.Errorf("%s: %s: Auto-Heal cannot do %q", os.os, p.ID, a.Title)
				}
			}
		}
		for _, c := range res.ChokePoints {
			if found := windowsOnly.FindString(c.Title); found != "" {
				t.Errorf("%s: fix: %s", os.os, c.Title)
			}
		}
	}
}
