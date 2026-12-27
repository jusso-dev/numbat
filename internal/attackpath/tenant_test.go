package attackpath

import (
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
)

func readTenant(change func(*m365.Snapshot)) *m365.Snapshot {
	s := &m365.Snapshot{PrimaryDomain: "example.gov.au", Coverage: map[string]m365.AreaStatus{}}
	for _, a := range m365.AllAreas {
		s.Coverage[a] = m365.AreaStatus{Status: m365.AreaOK}
	}
	s.ConditionalAccess = m365.ConditionalAccessSummary{LegacyAuthBlocked: true, CompliantDeviceEnforced: true, PhishingResistantAdmins: true}
	change(s)
	return s
}

func globalAdmin(name, kind string) m365.PrivilegedRoleAssignment {
	return m365.PrivilegedRoleAssignment{PrincipalName: name, RoleName: "Global Administrator", AssignmentType: kind}
}

func TestTheTenantPathSaysOnlyWhatTheTenantShows(t *testing.T) {
	find := func(change func(*m365.Snapshot)) *DiscoveredPath {
		return pathFrom(Analyze(Input{M365: readTenant(func(s *m365.Snapshot) {
			s.ConditionalAccess.PhishingResistantAdmins = false
			change(s)
		})}), "AP-CLOUD-ENTRA-TIER0")
	}
	careful := find(func(s *m365.Snapshot) {
		s.PrivilegedIdentity.Assignments = []m365.PrivilegedRoleAssignment{globalAdmin("al@example.gov.au", "pim_eligible"), {PrincipalName: "sam@example.gov.au", RoleName: "Reports Reader", AssignmentType: "permanent"}}
		s.EntraMFA.Users = []m365.UserMFAState{{UserPrincipalName: "al@example.gov.au", IsAdmin: true, IsMFARegistered: true, IsPhishingResistant: true}}
	})
	if careful == nil || careful.Severity != "medium" {
		t.Fatalf("everyone uses passkeys and turns the role on when needed: %+v", careful)
	}
	if said := strings.Join(append(careful.Steps, careful.Likelihood), " "); strings.Contains(said, "always on") || strings.Contains(said, "sam@") || strings.Contains(said, "0 administrators") {
		t.Fatalf("the steps contradict the tenant: %s", said)
	}
	careless := find(func(s *m365.Snapshot) {
		s.PrivilegedIdentity.Assignments = []m365.PrivilegedRoleAssignment{globalAdmin("al@example.gov.au", "permanent")}
		s.EntraMFA.Users = []m365.UserMFAState{{UserPrincipalName: "al@example.gov.au", IsAdmin: true, IsMFARegistered: true}}
	})
	if careless == nil || careless.Severity != "critical" || !strings.Contains(strings.Join(careless.Steps, " "), "always on for al@example.gov.au") {
		t.Fatalf("%+v", careless)
	}
}

func TestPhishingReachesTheTenantOnlyThroughAnAdministrator(t *testing.T) {
	pc := sound("pc1")
	pc.OSName, pc.SecurityPosture.OfficeMacrosRestricted = "Windows 11 Enterprise", false
	chrome := flaw(pc, "Google Chrome", opensIt, func(f *store.VulnFinding) { f.WingetID = "Google.Chrome" })
	find := func(user string, dev store.Device) *DiscoveredPath {
		return pathFrom(Analyze(Input{Devices: []store.Device{dev}, Findings: []store.VulnFinding{chrome}, M365: readTenant(func(s *m365.Snapshot) {
			s.PrivilegedIdentity.Assignments = []m365.PrivilegedRoleAssignment{globalAdmin("al@example.gov.au", "permanent")}
			s.Intune.Devices = []m365.IntuneDeviceRecord{{ID: "x", DeviceName: "PC1", UserPrincipal: user, ComplianceState: "compliant", IsEncrypted: true}}
		})}), "AP-ID-")
	}
	if p := find("reception@example.gov.au", pc); p != nil {
		t.Fatalf("Intune says reception uses it, and they are not an administrator: %s", p.Title)
	}
	p := find("al@example.gov.au", pc)
	if p == nil || p.Severity != "critical" || !strings.Contains(strings.Join(p.Steps, " "), "the session of al@example.gov.au") {
		t.Fatalf("%+v", p)
	}
	server := pc
	server.OSName = "Windows Server 2022"
	if p := find("", server); p != nil {
		t.Fatalf("nobody reads their email on a server: %s", p.Title)
	}
	if find("", pc) == nil {
		t.Fatal("nobody knows who uses it, and it has two weaknesses")
	}
	// Encryption has nothing to do with phishing, so it changes nothing here.
	pc.SecurityPosture.DiskEncrypted = false
	q := find("al@example.gov.au", pc)
	if q == nil || q.RiskScore != p.RiskScore || len(q.BreakTheChain) != len(p.BreakTheChain) {
		t.Fatalf("encryption changed a phishing path: %d to %d", p.RiskScore, q.RiskScore)
	}
}

// No attack paths only means something when there was something to look at.
func TestDocumentsSayWhatWasLookedAt(t *testing.T) {
	documents := func(in Input) (*AnalysisResult, string) {
		res := Analyze(in)
		brief, err := RenderBrief("Org", res)
		if err != nil {
			t.Fatal(err)
		}
		return res, brief + RenderMarkdownBrief("Org", res)
	}
	res, text := documents(Input{Devices: []store.Device{{ID: "d", Hostname: "PC", OS: "windows", OSName: "windows"}}}) // enrolled, and has not reported
	if len(res.Summary.LookedAt) != 0 || strings.Count(text, "had nothing to look at") != 2 || strings.Contains(text, "found no way") {
		t.Errorf("%v\n%s", res.Summary.LookedAt, text)
	}
	snap := &m365.Snapshot{Coverage: map[string]m365.AreaStatus{m365.AreaMFA: {Status: m365.AreaOK}}}
	res, text = documents(Input{Devices: []store.Device{{ID: "m", Hostname: "MAC", OS: "darwin", OSBuild: "26A1"}}, M365: snap, Scans: []store.ScanRun{{ScanType: "lan", Target: "10.0.0.0/24"}}})
	if got := strings.Join(res.Summary.LookedAt, ", "); got != "1 endpoint, Microsoft 365, 1 scan" || !strings.Contains(text, "1 endpoint, Microsoft 365 and 1 scan") || strings.Contains(text, "nothing to look at") {
		t.Errorf("%s\n%s", got, text)
	}
	if sim := Simulate(res, nil); sim != nil && len(sim.After.LookedAt) != 3 {
		t.Errorf("after a fix: %v", sim.After.LookedAt)
	}
}
