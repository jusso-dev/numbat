package attackpath

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func ids(res *AnalysisResult) []string {
	out := []string{}
	for _, p := range res.Paths {
		out = append(out, p.ID)
	}
	slices.Sort(out)
	return out
}

func TestWhatNobodyCouldReadIsNotAWeakness(t *testing.T) {
	for _, section := range []string{protocol.SectionAntivirus, protocol.SectionFirewall, protocol.SectionHardware, protocol.SectionHardening, protocol.SectionOffice, protocol.SectionUpdates, protocol.SectionEncryption} {
		d := sound("srv1")
		d.Criticality = "critical"
		d.SecurityPosture = protocol.SecurityPosture{FailedSections: []string{section}, OSCriticalPending: 1}
		all := sound("srv1").SecurityPosture
		// Only the unreadable part keeps its empty values.
		p := &d.SecurityPosture
		if section != protocol.SectionAntivirus {
			p.AVProduct, p.AVEnabled, p.AVRealtimeProtection, p.AVSignaturesUpToDate = all.AVProduct, true, true, true
			p.ASREnabled, p.ASRRulesCount, p.ControlledFolderAccess = true, fullASR, true
		}
		if section != protocol.SectionFirewall {
			p.FirewallEnabled, p.FirewallProfilesEnabled = true, 3
		}
		if section != protocol.SectionHardening {
			p.SMBv1Disabled, p.WindowsLAPSEnabled = true, true
		}
		p.HardeningReported = true
		if section != protocol.SectionUpdates {
			p.OSCriticalPending = 0
		}
		p.DiskEncrypted, p.OfficeMacrosRestricted = section != protocol.SectionEncryption, section != protocol.SectionOffice
		if section == protocol.SectionHardware {
			d.Hardware = protocol.HardwareInfo{}
		}
		if got := ids(Analyze(Input{Devices: []store.Device{d}})); len(got) != 0 {
			t.Errorf("%s could not be read, and gave %v", section, got)
		}
	}
	linux := sound("lnx1")
	linux.OS, linux.OSName, linux.Criticality = "linux", "Ubuntu 24.04 LTS", "critical"
	linux.SecurityPosture = protocol.SecurityPosture{FirewallEnabled: true, DiskEncrypted: true}
	if got := ids(Analyze(Input{Devices: []store.Device{linux}})); len(got) != 0 {
		t.Errorf("a Linux server was marked down for what its agent does not look at: %v", got)
	}
}

func TestADatabaseIsOnlyReachableIfSomethingShowsIt(t *testing.T) {
	db := sound("db1")
	db.IPAddress = "10.0.0.5"
	db.SecurityPosture.ListeningPorts = []protocol.ListeningService{{Port: 1433, BindAddress: "0.0.0.0", Exposure: "all_interfaces"}}
	scan := store.ScanRun{ScanType: "lan", Target: "10.0.0.0/24", Findings: []store.ScanFinding{{Category: "lan_host", Host: "10.0.0.5", Port: 1433, Severity: "medium", Title: "SQL Server can be reached"}}}
	find := func(d store.Device, scans ...store.ScanRun) *DiscoveredPath {
		return pathFrom(Analyze(Input{Devices: []store.Device{d}, Scans: scans}), "AP-LAN-DB-")
	}
	if p := find(db); p != nil {
		t.Fatalf("the firewall is on, and nothing got through it: %s", p.Likelihood)
	}
	if p := find(db, scan); p == nil || !strings.Contains(p.Likelihood, "a scan got through") {
		t.Fatalf("a scan connected to it: %+v", p)
	}
	off := db
	off.SecurityPosture.FirewallEnabled = false
	if p := find(off); p == nil || !strings.Contains(p.Likelihood, "the firewall is not fully on") {
		t.Fatalf("%+v", p)
	}
	for _, addr := range []string{"127.0.0.1", "[::1]", "[::ffff:127.0.0.1]"} {
		local := off
		local.SecurityPosture.ListeningPorts = []protocol.ListeningService{{Port: 9200, BindAddress: addr, Exposure: "all_interfaces"}}
		if find(local) != nil {
			t.Errorf("%s only answers the server itself", addr)
		}
	}
}

func TestAnAccountEveryEndpointHasIsNotAFinding(t *testing.T) {
	estate := func(account string, change func(*store.Device)) *DiscoveredPath {
		in := Input{}
		for i := range 3 {
			d := sound(fmt.Sprintf("pc%d", i))
			d.LocalAdmins = []string{account}
			if change != nil {
				change(&d)
			}
			in.Devices = append(in.Devices, d)
		}
		return pathFrom(Analyze(in), "AP-SHARED-ADMIN-")
	}
	for _, account := range []string{`CORP\Domain Admins`, "Administrator", "S-1-12-1-1163049821-1337008-2-3"} {
		if p := estate(account, nil); p != nil {
			t.Errorf("%s: %s", account, p.Title)
		}
	}
	if estate(`CORP\helpdesk`, nil) == nil {
		t.Error("one account that opens three endpoints was missed")
	}
	if p := estate(`CORP\helpdesk`, func(d *store.Device) { d.SecurityPosture.CredentialGuard = true }); p != nil {
		t.Errorf("Credential Guard keeps the password out of reach on every one: %s", p.Title)
	}
}

func TestOnePathListsEverythingThatHasToBeFixed(t *testing.T) {
	old := sound("pc1")
	old.SecurityPosture.ASRRulesCount = 0
	for _, app := range []string{"Adobe Flash Player", "Python 2.7"} {
		old.Software = append(old.Software, protocol.SoftwareItem{Name: app, Version: "1", EndOfLife: true})
	}
	run := store.ScanRun{ScanType: "external", Target: "203.0.113.9"}
	for _, port := range []int{3389, 445, 6379} {
		run.Findings = append(run.Findings, store.ScanFinding{Category: "port", Port: port, Severity: "critical", Title: fmt.Sprint(port)})
	}
	in := Input{Devices: []store.Device{old}, Scans: []store.ScanRun{run}}
	res := Analyze(in)
	for prefix, want := range map[string]int{"AP-EOL-": 2, "AP-NET-": 3} {
		p := pathFrom(res, prefix)
		if p == nil || len(p.NeedsAll) != want {
			t.Fatalf("%s: every one of them has to be fixed, not just the first: %+v", prefix, p)
		}
	}
	if p := pathFrom(res, "AP-NET-"); p.Severity != "critical" || !strings.HasPrefix(p.Title, "Redis, ") {
		t.Errorf("Redis often has no password, so it comes first: %s, %s", p.Severity, p.Title)
	}
}

// randomEstate makes a small estate with a random set of weaknesses.
func randomEstate(r *rand.Rand) Input {
	b := func() bool { return r.IntN(2) == 0 }
	in := Input{}
	apps := []struct{ name, winget string }{{"Google Chrome", "Google.Chrome"}, {"Mozilla Firefox (x64 en-US)", "Mozilla.Firefox"}, {"Apache Tomcat 10", ""}, {"Windows Server 2022", ""}}
	for i := range 1 + r.IntN(4) {
		d := sound(fmt.Sprintf("d%d", i))
		d.OS = []string{"windows", "windows", "windows", "linux", "darwin"}[r.IntN(5)]
		d.InternetFacing, d.Criticality = r.IntN(3) == 0, []string{"standard", "high", "critical"}[r.IntN(3)]
		p := &d.SecurityPosture
		p.AVRealtimeProtection, p.FirewallEnabled, p.DiskEncrypted, p.OfficeMacrosRestricted, p.SMBv1Disabled, p.ControlledFolderAccess, p.AVSignaturesUpToDate = b(), b(), b(), b(), b(), b(), b()
		p.ASRRulesCount = []int{0, 4, 7, fullASR}[r.IntN(4)]
		p.ASREnabled = p.ASRRulesCount > 0
		p.OSCriticalPending = r.IntN(3)
		for _, a := range []string{`C\helpdesk`, `C\svc-backup`, `C\jo`, `C\al`} {
			if b() {
				d.LocalAdmins = append(d.LocalAdmins, a)
			}
		}
		for _, port := range []int{1433, 6379} {
			if r.IntN(3) == 0 {
				p.ListeningPorts = append(p.ListeningPorts, protocol.ListeningService{Port: port, BindAddress: "0.0.0.0", Exposure: "all_interfaces"})
			}
		}
		for _, n := range []string{"Flash", "Py2"} {
			if r.IntN(4) == 0 {
				d.Software = append(d.Software, protocol.SoftwareItem{Name: n, Version: "1", EndOfLife: true})
			}
		}
		in.Devices = append(in.Devices, d)
		for j := range r.IntN(5) {
			app := apps[r.IntN(len(apps))]
			in.Findings = append(in.Findings, flaw(d, app.name, []string{anyone, onIt, opensIt, leak, ""}[r.IntN(5)], func(f *store.VulnFinding) {
				f.ID, f.CVEID, f.WingetID, f.InKEV, f.RealRiskScore = fmt.Sprint(d.ID, j), fmt.Sprintf("CVE-2025-%d%d", i, j), app.winget, b(), float64(40+r.IntN(55))
				f.RiskTier = "medium"
				if f.InKEV {
					f.RiskTier = "extreme"
				}
				if app.name == "Windows Server 2022" {
					f.E8Strategy = "Patch Operating Systems"
				}
			}))
		}
	}
	if b() {
		in.M365 = readTenant(func(s *m365.Snapshot) {
			s.ConditionalAccess.PhishingResistantAdmins, s.ConditionalAccess.CompliantDeviceEnforced, s.ConditionalAccess.LegacyAuthBlocked = b(), b(), b()
			if b() {
				s.PrivilegedIdentity.Assignments = []m365.PrivilegedRoleAssignment{globalAdmin("al", "permanent")}
			}
			s.ExchangeEmail.Domains = []m365.DomainEmailPosture{{Domain: "example.gov.au", DMARCStatus: []string{m365.DMARCEnforced, m365.DMARCMissing}[r.IntN(2)]}}
		})
	}
	if b() {
		run := store.ScanRun{ScanType: "external", Target: "203.0.113.9"}
		for _, port := range []int{1433, 3306, 445, 6379} {
			if b() {
				run.Findings = append(run.Findings, store.ScanFinding{Category: "port", Port: port, Severity: "critical", Title: fmt.Sprint(port)})
			}
		}
		in.Scans = append(in.Scans, run)
	}
	return in
}

// TestAFixNeverMakesThingsWorse makes every suggested fix on many estates, looks again, and compares that with what the
// page promised.
func TestAFixNeverMakesThingsWorse(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 99))
	pol := NormalizePolicy(nil)
	fixes := 0
	for n := range 250 {
		in := randomEstate(r)
		before := Analyze(in)

		shuffled := in
		shuffled.Devices, shuffled.Findings = slices.Clone(in.Devices), slices.Clone(in.Findings)
		r.Shuffle(len(shuffled.Devices), func(i, j int) { shuffled.Devices[i], shuffled.Devices[j] = shuffled.Devices[j], shuffled.Devices[i] })
		r.Shuffle(len(shuffled.Findings), func(i, j int) {
			shuffled.Findings[i], shuffled.Findings[j] = shuffled.Findings[j], shuffled.Findings[i]
		})
		if again := Analyze(shuffled); again.Summary.AggregateExposureScore != before.Summary.AggregateExposureScore || !slices.Equal(ids(again), ids(before)) {
			t.Fatalf("estate %d: the order of the data changed the result", n)
		}

		scores := map[string]int{}
		for _, p := range before.Paths {
			scores[p.ID] = p.RiskScore
		}
		for _, cp := range before.ChokePoints {
			fixes++
			fixed := applicable(in)
			inOrder(cp.Remediation.change)(&fixed)
			left := map[string]int{}
			after := discover(fixed, pol)
			for _, p := range after {
				left[p.ID] = p.RiskScore
			}
			for _, id := range cp.AffectedPathIDs {
				if _, there := left[id]; there {
					t.Fatalf("estate %d: %q is said to break %s, which is still there", n, cp.Title, id)
				}
			}
			for id, score := range left {
				was, there := scores[id]
				if !there {
					t.Fatalf("estate %d: %q opened a path that was not there: %s", n, cp.Title, id)
				}
				if score > was {
					t.Fatalf("estate %d: %q took %s from %d to %d", n, cp.Title, id, was, score)
				}
			}
			if got, said := computeExposureScore(after), Simulate(before, []string{cp.ID}).After.AggregateExposureScore; got > said {
				t.Fatalf("estate %d: %q was said to leave exposure at %d, but it is %d", n, cp.Title, said, got)
			}
		}
	}
	if fixes < 500 {
		t.Fatalf("only %d fixes were tried, so this proves little", fixes)
	}
}

func TestAPlanIncludesFixesThatOnlyWorkTogether(t *testing.T) {
	run := store.ScanRun{ScanType: "external", Target: "203.0.113.9"}
	for _, port := range []int{3389, 445} {
		run.Findings = append(run.Findings, store.ScanFinding{Category: "port", Port: port, Severity: "high", Title: fmt.Sprint(port)})
	}
	res := Analyze(Input{Scans: []store.ScanRun{run}})
	plan := ComputeOptimalRemediationPlan(res, 5, false)
	if len(plan.Steps) != 2 || plan.TotalPathsBroken != 1 || plan.RemainingPaths != 0 || plan.EndingExposureScore != 0 {
		t.Fatalf("closing both ports closes the path: %+v", plan)
	}
	if sim := Simulate(res, plan.SelectedChokePointIDs); sim.PathsBrokenCount != 1 {
		t.Fatalf("the plan and the simulation disagree: %+v", sim)
	}
	if short := ComputeOptimalRemediationPlan(res, 1, false); len(short.Steps) != 0 {
		t.Fatal("one fix out of two was planned, which closes nothing")
	}
}

func TestTwoEndpointsWithOneNameHaveTheirOwnPaths(t *testing.T) {
	a, b := sound("a"), sound("b")
	a.Hostname, b.Hostname = "FILE01", "FILE01"
	a.SecurityPosture.AVRealtimeProtection, b.SecurityPosture.AVRealtimeProtection = false, false
	in := Input{Devices: []store.Device{a, b}}
	both := Analyze(in)
	if len(both.Paths) != 2 || both.Paths[0].ID == both.Paths[1].ID {
		t.Fatalf("%v", ids(both))
	}
	in.SuppressedPathIDs = []string{both.Paths[0].ID}
	if left := Analyze(in); len(left.Paths) != 1 {
		t.Fatalf("accepting the risk on one hid it on the other: %v", ids(left))
	}
	if n := len(both.Through(&a)); n != 1 {
		t.Fatalf("one of them is on %d paths", n)
	}
	if strings.Contains(both.Paths[0].DefenderKQL, "(a)") || strings.Contains(both.Paths[0].DefenderKQL, "(b)") {
		t.Fatalf("Defender does not know this name: %s", both.Paths[0].DefenderKQL)
	}
}

func TestOldEvidenceSaysHowOldItIs(t *testing.T) {
	d := sound("pc1")
	d.SecurityPosture.AVRealtimeProtection = false
	d.LastSeenAt = d.LastSeenAt.AddDate(0, 0, -300)
	if p := pathFrom(Analyze(Input{Devices: []store.Device{d}}), "AP-CTRL-"); !strings.Contains(p.Likelihood, "This is from its last report, on ") {
		t.Fatalf("%s", p.Likelihood)
	}
}
