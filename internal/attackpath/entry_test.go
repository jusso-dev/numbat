package attackpath

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const (
	anyone  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	crash   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
	leak    = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	onIt    = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
	opensIt = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"
	account = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
)

// sound is an endpoint with nothing wrong with it.
func sound(id string) store.Device {
	return store.Device{
		ID: id, Hostname: strings.ToUpper(id), OS: "windows", OSName: "Windows Server 2022", OSBuild: "20348.1", Criticality: "standard", LastSeenAt: time.Now().UTC(),
		Hardware: protocol.HardwareInfo{SecureBoot: true, TPMVersion: "2.0"},
		SecurityPosture: protocol.SecurityPosture{
			AVProduct: "Microsoft Defender", AVEnabled: true, AVRealtimeProtection: true, AVSignaturesUpToDate: true, ASREnabled: true, ASRRulesCount: fullASR, ControlledFolderAccess: true,
			FirewallEnabled: true, FirewallProfilesEnabled: 3, DiskEncrypted: true, SMBv1Disabled: true, OfficeMacrosRestricted: true, WindowsLAPSEnabled: true, HardeningReported: true, OSSupported: true,
		},
	}
}

func onInternet(id string) store.Device {
	d := sound(id)
	d.InternetFacing = true
	return d
}

func flaw(d store.Device, software, vector string, change func(*store.VulnFinding)) store.VulnFinding {
	f := store.VulnFinding{
		DeviceID: d.ID, Hostname: d.Hostname, CVEID: "CVE-2025-0001", SoftwareName: software, InstalledVersion: "1.0", FixedVersion: "2.0", UpdateTo: "2.0",
		CVSSScore: 9.8, CVSSVector: vector, InKEV: true, RiskTier: "extreme", RealRiskScore: 90, Status: "open", E8Strategy: "Patch Applications",
	}
	if change != nil {
		change(&f)
	}
	return f
}

func pathFrom(res *AnalysisResult, prefix string) *DiscoveredPath {
	i := slices.IndexFunc(res.Paths, func(p DiscoveredPath) bool { return strings.HasPrefix(p.ID, prefix) })
	if i < 0 {
		return nil
	}
	return &res.Paths[i]
}

func TestOnlyFlawsAnyoneCanReachAreAWayIn(t *testing.T) {
	web := onInternet("web1")
	notUsed := func(f *store.VulnFinding) { f.InKEV, f.RiskTier = false, "high" }
	for name, tc := range map[string]struct {
		vector string
		change func(*store.VulnFinding)
		want   string
	}{
		"used by attackers, open to anyone":     {anyone, nil, "can take over WEB1"},
		"severe, open to anyone, not yet used":  {anyone, notUsed, "can take over WEB1"},
		"used by attackers, but only leaks":     {leak, nil, "can get into WEB1"},
		"scored before anyone gave it a vector": {"", nil, "can take over WEB1"},
		"needs to be on the server already":     {onIt, nil, ""},
		"needs someone to open something":       {opensIt, nil, ""},
		"needs an account":                      {account, nil, ""},
		"only crashes it, and is not used":      {crash, notUsed, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p := pathFrom(Analyze(Input{Devices: []store.Device{web}, Findings: []store.VulnFinding{flaw(web, "Apache Tomcat 10", tc.vector, tc.change)}}), "AP-EXT-")
			switch {
			case tc.want == "" && p != nil:
				t.Fatalf("this is not a way in: %s", p.Title)
			case tc.want != "" && (p == nil || !strings.Contains(p.Title, tc.want)):
				t.Fatalf("got %+v, want %q", p, tc.want)
			}
		})
	}
}

func TestAdviceMatchesWhatHasBeenPublished(t *testing.T) {
	web := onInternet("web1")
	advice := func(changes ...func(*store.VulnFinding)) (titles []string, broken []bool) {
		t.Helper()
		var findings []store.VulnFinding
		for i, change := range changes {
			f := flaw(web, "Apache Tomcat 10", anyone, change)
			f.CVEID += strings.Repeat("0", i)
			findings = append(findings, f)
		}
		p := pathFrom(Analyze(Input{Devices: []store.Device{web}, Findings: findings}), "AP-EXT-")
		if p == nil {
			t.Fatal("no path")
		}
		for _, a := range p.BreakTheChain {
			titles, broken = append(titles, a.Title), append(broken, a.Breaks)
		}
		return titles, broken
	}

	if got, breaks := advice(func(f *store.VulnFinding) { f.FixedVersion, f.UpdateTo, f.NewerThan = "", "", "10.1.40" }); got[0] != "Update Apache Tomcat 10 to a version newer than 10.1.40" || !breaks[0] {
		t.Fatalf("%q %v", got, breaks)
	}
	none := func(f *store.VulnFinding) { f.FixedVersion, f.UpdateTo = "", "" }
	if got, breaks := advice(none); got[0] != "Remove Apache Tomcat 10 from WEB1, or limit who can connect to it" || !breaks[0] {
		t.Fatalf("%q %v", got, breaks)
	}
	// The update fixes one flaw and leaves the other, so it does not break the path by itself.
	got, breaks := advice(nil, none)
	i := slices.Index(got, "Update Apache Tomcat 10 to 2.0 or later")
	if i < 0 || breaks[i] {
		t.Fatalf("the update leaves a flaw with no fix, but is said to break the path: %q %v", got, breaks)
	}
}

func TestAFlawNeverLowersTheRiskOfAServer(t *testing.T) {
	web := onInternet("web1")
	web.SecurityPosture.OSCriticalPending = 2
	worst := func(findings ...store.VulnFinding) int {
		top := 0
		for _, p := range Analyze(Input{Devices: []store.Device{web}, Findings: findings}).Paths {
			top = max(top, p.RiskScore)
		}
		return top
	}
	before := worst()
	after := worst(flaw(web, "Windows Server 2022", anyone, func(f *store.VulnFinding) { f.E8Strategy, f.RealRiskScore = "Patch Operating Systems", 65 }))
	if after < before {
		t.Fatalf("finding a flaw that attackers use took the risk from %d to %d", before, after)
	}
}

func TestALinuxFlawIsAWayInOnlyThroughAService(t *testing.T) {
	d := onInternet("lnx1")
	d.OS, d.OSName = "linux", "Ubuntu 24.04 LTS"
	for software, tc := range map[string]struct {
		used, wayIn bool
	}{
		"openssh": {false, true}, "openssl": {true, false}, "libxml2": {false, false}, "Linux kernel": {true, false}, "python3.12": {true, false},
		"cacti": {true, true}, "netkit-telnet": {true, true}, "wordpress": {true, true}, "some-daemon": {false, false},
	} {
		f := flaw(d, software, anyone, func(f *store.VulnFinding) { f.DeviceOS, f.InstalledVersion, f.InKEV = "linux", "1.2-3ubuntu1", tc.used })
		if got := pathFrom(Analyze(Input{Devices: []store.Device{d}, Findings: []store.VulnFinding{f}}), "AP-EXT-") != nil; got != tc.wayIn {
			t.Errorf("%s, used in attacks %v: way in %v", software, tc.used, got)
		}
	}
}

func TestMissingLinuxUpdatesNeedSomethingToAttack(t *testing.T) {
	flaw := func(software string) store.VulnFinding {
		return store.VulnFinding{ID: "f-" + software, DeviceID: "l", DeviceOS: "linux", Hostname: "LNX", CVEID: "CVE-1", SoftwareName: software, InstalledVersion: "1:1.0-1",
			CVSSScore: 9.8, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", RiskTier: "extreme", Status: "open"}
	}
	for name, tc := range map[string]struct {
		findings []store.VulnFinding
		outside  bool
		want     bool
	}{
		"a service":                              {[]store.VulnFinding{flaw("vim"), flaw("openssh")}, false, true},
		"only tools and libraries":               {[]store.VulnFinding{flaw("vim"), flaw("glibc")}, false, false},
		"nothing is known about the updates":     {nil, false, false},
		"the internet, which has its own path 1": {[]store.VulnFinding{flaw("openssh")}, true, false},
	} {
		d := store.Device{ID: "l", Hostname: "LNX", OS: "linux", OSName: "Ubuntu 24.04", Criticality: "critical", InternetFacing: tc.outside, LastSeenAt: time.Now(),
			SecurityPosture: protocol.SecurityPosture{OSSupported: true, OSCriticalPending: 1, FirewallEnabled: true, DiskEncrypted: true}}
		got := slices.ContainsFunc(Analyze(Input{Devices: []store.Device{d}, Findings: tc.findings}).Paths, func(p DiscoveredPath) bool { return p.ID == "AP-OS-PATCH-SLA-LNX" })
		if got != tc.want {
			t.Errorf("%s: path=%v", name, got)
		}
	}
}

func TestTheFirstAccountOfACloudServerIsNotShared(t *testing.T) {
	shared := func(os, account string) bool {
		var devices []store.Device
		for _, id := range []string{"a", "b"} {
			devices = append(devices, store.Device{ID: id, Hostname: id, OS: os, LocalAdmins: []string{account}, LastSeenAt: time.Now()})
		}
		return slices.ContainsFunc(Analyze(Input{Devices: devices}).Paths, func(p DiscoveredPath) bool { return strings.HasPrefix(p.ID, "AP-SHARED-ADMIN-") })
	}
	if shared("linux", "azureuser") || !shared("linux", "deploy-svc") || !shared("windows", "admin") {
		t.Errorf("azureuser=%v deploy-svc=%v, admin on Windows=%v", shared("linux", "azureuser"), shared("linux", "deploy-svc"), shared("windows", "admin"))
	}
}
