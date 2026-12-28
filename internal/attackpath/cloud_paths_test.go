package attackpath

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/kqlcheck"
	"github.com/jusso-dev/numbat/internal/mitre"
	"github.com/jusso-dev/numbat/internal/store"
)

func sampleCloudServices(t *testing.T) []cloud.Service {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c := cloud.NewConnector(st, cloud.Config{})
	c.UseSample()
	services, err := c.Connected(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return services
}

func makeCloudService(id, name string, findings ...cloud.Finding) cloud.Service {
	return cloud.Service{
		ID:        id,
		Name:      name,
		Connected: true,
		Snapshot: &cloud.Snapshot{
			Service:  id,
			Target:   name + " test target",
			Mode:     "live",
			Scope:    []string{name + " scope"},
			Findings: findings,
		},
	}
}

func failFinding(id, problem, fix string, names ...string) cloud.Finding {
	wrong := make([]cloud.Resource, 0, len(names))
	for i, name := range names {
		wrong = append(wrong, cloud.Resource{ID: id + "-" + name, Name: name, Where: "sub-1", Note: problem})
		if i >= 10 {
			break
		}
	}
	return cloud.Finding{
		Check:      cloud.Check{ID: id, Problem: problem, Fix: fix, Severity: "high"},
		Status:     cloud.Fail,
		Found:      "Test finding failed.",
		Wrong:      wrong,
		WrongTotal: len(wrong),
	}
}

func allEightCloudServices() []cloud.Service {
	return []cloud.Service{
		makeCloudService(cloud.Azure, "Azure",
			failFinding("AZ-NETWORK-REMOTE", "A network security group lets the internet reach remote access", "Remove the rule or use Azure Bastion.", "nsg-vm-01"),
			failFinding("AZ-NETWORK-DATABASE", "A network security group lets the internet reach databases or file shares", "Remove the rule or allow only private servers.", "nsg-db-01"),
			failFinding("AZ-NETWORK-NO-NSG", "A public network interface has no network security group", "Attach a network security group.", "nic-open-01"),
			failFinding("AZ-STORAGE-PUBLIC", "Storage accounts allow anonymous access", "Turn off Allow Blob anonymous access.", "acctpublic1", "acctpublic2"),
			failFinding("AZ-REGISTRY-ANONYMOUS", "Anyone can download container images", "Turn off anonymous pull on the registry.", "acrpublic01"),
			failFinding("AZ-AKS-API-ACCESS", "AKS API servers are open to the internet", "Restrict AKS API server access.", "aks-open-01"),
			failFinding("AZ-DISK-PUBLIC", "Managed disks allow public network access", "Turn off public access on the disk.", "vm-data-01"),
			failFinding("AZ-WEB-REMOTE-DEBUG", "Web apps have remote debugging turned on", "Turn off Remote debugging on the web app.", "portal-debug-01"),
			failFinding("AZ-BACKUP-SOFTDELETE", "Recovery Services vaults have soft delete turned off", "Turn on soft delete on the vault.", "rsv-prod-01"),
			failFinding("AZ-APPGW-WAF", "Application Gateways do not block attacks with a Web Application Firewall", "Enable WAF Prevention mode on the gateway.", "agw-prod-01"),
			failFinding("AZ-ACCESS-APPS", "An app is an owner of a subscription", "Give the app a smaller role.", "Production"),
		),
		makeCloudService(cloud.DevOps, "Azure DevOps",
			failFinding("DO-PROJECT-PUBLIC", "Anyone can read a project", "Change project visibility to private.", "Open data"),
			failFinding("DO-REPO-REVIEW", "The main branch can be changed without a reviewer", "Require at least one reviewer on the default branch.", "infra-repo"),
			failFinding("DO-REPO-RESET-VOTES", "Pull request approvals do not reset when new commits are pushed", "Reset reviewer votes when new changes are pushed.", "datasets"),
			failFinding("DO-CONNECTION-OPEN", "Any pipeline can use a service connection", "Restrict service connection permissions.", "Prod connection"),
			failFinding("DO-PIPELINE-FORKS", "Builds of forks can get your secrets", "Block secrets for fork builds.", "Open data"),
			failFinding("DO-VARIABLES-SECRET", "A variable group shows what looks like a password", "Rotate the password and lock the variable.", "release-vars"),
		),
		makeCloudService(cloud.Atlassian, "Jira and Confluence",
			failFinding("AT-JIRA-PROJECTS", "Anyone can read Jira projects", "Remove Public from Browse projects.", "HELP"),
			failFinding("AT-CONFLUENCE-SPACES", "Anyone can read Confluence spaces", "Turn off anonymous access on each space.", "ITOPS"),
			failFinding("AT-JIRA-PEOPLE", "Anyone can look up your staff in Jira", "Remove Public from Browse users and groups.", "Public"),
			failFinding("AT-JIRA-FILTERS", "Anyone can see saved searches in Jira", "Restrict filter sharing.", "All incidents"),
			failFinding("AT-JIRA-DASHBOARDS", "Anyone can open dashboards in Jira", "Restrict dashboard sharing.", "Ops board"),
			failFinding("AT-JIRA-WRITE", "Anyone can write in Jira", "Remove Public from Create work items.", "Public"),
		),
	}
}

func assertCloudPathInvariants(t *testing.T, res *AnalysisResult) {
	t.Helper()
	for _, p := range res.Paths {
		if !strings.HasPrefix(p.ID, "AP-CLOUD-") {
			continue
		}
		if len(p.Title) > 120 || strings.HasSuffix(p.Title, ".") {
			t.Errorf("%s title too long or ends in full stop: %q", p.ID, p.Title)
		}
		for _, text := range []struct {
			where, val string
			sentence   bool
		}{
			{"title", p.Title, false},
			{"likelihood", p.Likelihood, true},
			{"business_risk", p.BusinessRisk, true},
			{"crown_jewel", p.CrownJewel, false},
		} {
			if found := jargon.FindString(text.val); found != "" {
				t.Errorf("%s %s has %q: %s", p.ID, text.where, found, text.val)
			}
			if found := oldWords.FindString(text.val); found != "" {
				t.Errorf("%s %s has forbidden word %q: %s", p.ID, text.where, found, text.val)
			}
			if text.sentence && (text.val == "" || !strings.HasSuffix(text.val, ".")) {
				t.Errorf("%s %s is not a sentence: %q", p.ID, text.where, text.val)
			}
		}
		for _, step := range p.Steps {
			if found := jargon.FindString(step); found != "" {
				t.Errorf("%s step has %q: %s", p.ID, found, step)
			}
			if found := oldWords.FindString(step); found != "" {
				t.Errorf("%s step has forbidden word %q: %s", p.ID, found, step)
			}
			if step == "" || !strings.HasSuffix(step, ".") {
				t.Errorf("%s step is not a sentence: %q", p.ID, step)
			}
		}
		for _, n := range p.Nodes {
			if found := jargon.FindString(n.Label + " / " + n.Sublabel); found != "" {
				t.Errorf("%s node has %q: %s / %s", p.ID, found, n.Label, n.Sublabel)
			}
			if found := oldWords.FindString(n.Label + " / " + n.Sublabel); found != "" {
				t.Errorf("%s node has forbidden word %q: %s / %s", p.ID, found, n.Label, n.Sublabel)
			}
		}
		for _, a := range p.BreakTheChain {
			if found := jargon.FindString(a.Title); found != "" {
				t.Errorf("%s fix title has %q: %s", p.ID, found, a.Title)
			}
			if found := jargon.FindString(a.Summary); found != "" {
				t.Errorf("%s fix summary has %q: %s", p.ID, found, a.Summary)
			}
			if found := oldWords.FindString(a.Title + " " + a.Summary); found != "" {
				t.Errorf("%s fix has forbidden word %q", p.ID, found)
			}
			if a.Summary == "" || !strings.HasSuffix(a.Summary, ".") {
				t.Errorf("%s fix summary is not a sentence: %q", p.ID, a.Summary)
			}
			if a.AutoHealReady || a.CommandPreview != "" {
				t.Errorf("%s cloud fix must not claim Auto-Heal command readiness: %+v", p.ID, a)
			}
		}

		wantSev := "medium"
		switch {
		case p.RiskScore >= 85:
			wantSev = "critical"
		case p.RiskScore >= 65:
			wantSev = "high"
		}
		if p.Severity != wantSev {
			t.Errorf("%s score %d has severity %s, want %s", p.ID, p.RiskScore, p.Severity, wantSev)
		}
		if p.Severity == "critical" && !slices.Contains([]string{"internet", "email", "cloud_identity", "webapp"}, p.EntryVector) {
			t.Errorf("%s critical path has internal entry vector %s", p.ID, p.EntryVector)
		}

		for _, problem := range kqlcheck.Problems(p.DefenderKQL) {
			t.Errorf("%s KQL problem: %s\n%s", p.ID, problem, p.DefenderKQL)
		}

		tactics := map[string]bool{}
		for _, tid := range p.MITRETechniques {
			tech, ok := mitre.Techniques[tid]
			if !ok {
				t.Errorf("%s unknown MITRE technique %s", p.ID, tid)
			}
			for _, tac := range tech.Tactics {
				tactics[tac] = true
			}
		}
		for _, e := range p.Edges {
			if e.TechniqueID != "" && e.TechniqueName == "" {
				t.Errorf("%s edge missing TechniqueName for %s", p.ID, e.TechniqueID)
			}
			for _, tac := range mitre.Techniques[e.TechniqueID].Tactics {
				tactics[tac] = true
			}
		}
		for _, tac := range p.MITRETactics {
			if !tactics[tac] {
				t.Errorf("%s lists tactic %q not covered by techniques %v", p.ID, tac, p.MITRETechniques)
			}
		}

		if doc := RenderRunbook("Example Agency", &p, nil); doc != "" {
			inPlainWords(t, p.ID+" runbook", doc)
		}
	}
}

func TestCloudAttackPathsDiscoverAllEightAndProveFixes(t *testing.T) {
	services := allEightCloudServices()
	in := Input{Cloud: services}
	res := Analyze(in)

	want := map[string]string{
		"AP-CLOUD-AZURE-NET-REMOTE":     "internet",
		"AP-CLOUD-AZURE-NET-DB":         "internet",
		"AP-CLOUD-AZURE-NO-NSG":         "internet",
		"AP-CLOUD-AZURE-STORAGE-PUBLIC": "internet",
		"AP-CLOUD-AZURE-ACR-PUBLIC":     "internet",
		"AP-CLOUD-AZURE-AKS-API":        "internet",
		"AP-CLOUD-AZURE-DISK-PUBLIC":    "internet",
		"AP-CLOUD-AZURE-WEB-DEBUG":      "internet",
		"AP-CLOUD-AZURE-BACKUP-DELETE":  "cloud_identity",
		"AP-CLOUD-AZURE-APPGW-WAF":      "internet",
		"AP-CLOUD-AZURE-OWNER-APP":      "cloud_identity",
		"AP-CLOUD-DEVOPS-PUBLIC":        "internet",
		"AP-CLOUD-DEVOPS-PIPELINE":      "internet", // DO-PIPELINE-FORKS fails here
		"AP-CLOUD-ATLASSIAN-PUBLIC":     "internet",
	}
	if len(res.Paths) != len(want) {
		t.Fatalf("got %d paths, want %d", len(res.Paths), len(want))
	}
	if got := strings.Join(res.Summary.LookedAt, ", "); got != "Azure, Azure DevOps, Jira and Confluence" {
		t.Fatalf("unexpected LookedAt: %s", got)
	}

	pol := NormalizePolicy(nil)
	byID := map[string]DiscoveredPath{}
	for _, p := range res.Paths {
		byID[p.ID] = p
		if wantVec, ok := want[p.ID]; !ok || p.EntryVector != wantVec {
			t.Errorf("unexpected path %s with entry_vector=%s (want %s)", p.ID, p.EntryVector, wantVec)
		}
		var all []change
		changesByID := map[string]change{}
		for _, act := range p.BreakTheChain {
			if act.change == nil {
				t.Fatalf("%s fix %s has nil change", p.ID, act.ID)
			}
			all = append(all, act.change)
			changesByID[act.ID] = act.change
			if gone := !withFixes(in, pol, act.change)[p.ID]; gone != act.Breaks {
				t.Errorf("%s fix %s Breaks=%v, rerun gone=%v", p.ID, act.ID, act.Breaks, gone)
			}
		}
		if withFixes(in, pol, all...)[p.ID] {
			t.Errorf("%s remains after applying all fixes", p.ID)
		}
		if len(p.ChokePointIDs) == 0 {
			if len(p.NeedsAll) < 2 {
				t.Fatalf("%s has no single breaking fix and NeedsAll=%v", p.ID, p.NeedsAll)
			}
			for i := range p.NeedsAll {
				var rest []change
				for j, id := range p.NeedsAll {
					if i != j {
						rest = append(rest, changesByID[id])
					}
				}
				if !withFixes(in, pol, rest...)[p.ID] {
					t.Errorf("%s does not actually require %s", p.ID, p.NeedsAll[i])
				}
			}
			if sim := Simulate(res, p.NeedsAll); sim.PathsBrokenCount != 1 {
				t.Errorf("%s Simulate(NeedsAll) broke %d paths, want 1", p.ID, sim.PathsBrokenCount)
			}
		}
	}

	if len(byID["AP-CLOUD-DEVOPS-PIPELINE"].NeedsAll) != 5 {
		t.Errorf("expected 5 NeedsAll fixes on AP-CLOUD-DEVOPS-PIPELINE, got %v", byID["AP-CLOUD-DEVOPS-PIPELINE"].NeedsAll)
	}
	if len(byID["AP-CLOUD-ATLASSIAN-PUBLIC"].NeedsAll) != 6 {
		t.Errorf("expected 6 NeedsAll fixes on AP-CLOUD-ATLASSIAN-PUBLIC, got %v", byID["AP-CLOUD-ATLASSIAN-PUBLIC"].NeedsAll)
	}

	assertCloudPathInvariants(t, res)

	// Confirm none of the caller's snapshots, findings, or resources were mutated.
	for _, svc := range services {
		for _, f := range svc.Snapshot.Findings {
			if f.Status != cloud.Fail {
				t.Errorf("input mutated: %s status became %s", f.ID, f.Status)
			}
			if len(f.Wrong) == 0 || f.WrongTotal == 0 {
				t.Errorf("input mutated: %s Wrong cleared", f.ID)
			}
		}
	}
}

func TestCloudNonFailStatusesAndDisconnectedServicesEmitNothing(t *testing.T) {
	checkIDs := []string{
		"AZ-NETWORK-REMOTE", "AZ-NETWORK-DATABASE", "AZ-NETWORK-NO-NSG", "AZ-STORAGE-PUBLIC", "AZ-REGISTRY-ANONYMOUS", "AZ-AKS-API-ACCESS", "AZ-DISK-PUBLIC", "AZ-WEB-REMOTE-DEBUG", "AZ-BACKUP-SOFTDELETE", "AZ-APPGW-WAF", "AZ-ACCESS-APPS",
		"DO-PROJECT-PUBLIC", "DO-REPO-REVIEW", "DO-REPO-RESET-VOTES", "DO-CONNECTION-OPEN", "DO-PIPELINE-FORKS", "DO-VARIABLES-SECRET",
		"AT-JIRA-PROJECTS", "AT-CONFLUENCE-SPACES", "AT-JIRA-PEOPLE", "AT-JIRA-FILTERS", "AT-JIRA-DASHBOARDS", "AT-JIRA-WRITE",
	}
	for _, status := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var az, devops, atl []cloud.Finding
		for _, id := range checkIDs {
			f := cloud.Finding{Check: cloud.Check{ID: id, Problem: "Example problem", Fix: "Example fix."}, Status: status}
			switch {
			case strings.HasPrefix(id, "AZ-"):
				az = append(az, f)
			case strings.HasPrefix(id, "DO-"):
				devops = append(devops, f)
			default:
				atl = append(atl, f)
			}
		}
		res := Analyze(Input{Cloud: []cloud.Service{
			makeCloudService(cloud.Azure, "Azure", az...),
			makeCloudService(cloud.DevOps, "Azure DevOps", devops...),
			makeCloudService(cloud.Atlassian, "Jira and Confluence", atl...),
		}})
		if len(res.Paths) != 0 {
			t.Errorf("status %s emitted %d paths: %+v", status, len(res.Paths), res.Paths)
		}
	}

	disconnected := allEightCloudServices()
	for i := range disconnected {
		disconnected[i].Connected = false
	}
	if res := Analyze(Input{Cloud: disconnected}); len(res.Paths) != 0 || len(res.Summary.LookedAt) != 0 {
		t.Errorf("disconnected services emitted %d paths and LookedAt=%v", len(res.Paths), res.Summary.LookedAt)
	}

	nilSnaps := []cloud.Service{{ID: cloud.Azure, Name: "Azure", Connected: true, Snapshot: nil}}
	if res := Analyze(Input{Cloud: nilSnaps}); len(res.Paths) != 0 || len(res.Summary.LookedAt) != 0 {
		t.Errorf("nil snapshot emitted %d paths and LookedAt=%v", len(res.Paths), res.Summary.LookedAt)
	}
}

func TestCloudDevOpsAndAtlassianVariants(t *testing.T) {
	// Single DevOps finding (DO-REPO-REVIEW only) uses cloud_identity and high severity, and Breaks=true.
	single := Analyze(Input{Cloud: []cloud.Service{
		makeCloudService(cloud.DevOps, "Azure DevOps",
			failFinding("DO-REPO-REVIEW", "The main branch can be changed without a reviewer", "Require at least one reviewer.", "api-repo"),
		),
	}})
	if len(single.Paths) != 1 {
		t.Fatalf("got %d paths, want 1", len(single.Paths))
	}
	p := single.Paths[0]
	if p.ID != "AP-CLOUD-DEVOPS-PIPELINE" || p.EntryVector != "cloud_identity" || p.Severity != "high" || !p.BreakTheChain[0].Breaks {
		t.Fatalf("unexpected single DevOps path: %+v", p)
	}
	assertCloudPathInvariants(t, single)

	// Atlassian with only Jira filters exposed is high, not critical, and does not claim Confluence is exposed.
	filtersOnly := Analyze(Input{Cloud: []cloud.Service{
		makeCloudService(cloud.Atlassian, "Jira and Confluence",
			failFinding("AT-JIRA-FILTERS", "Anyone can see saved searches in Jira", "Restrict filter sharing.", "Open incidents"),
		),
	}})
	if len(filtersOnly.Paths) != 1 {
		t.Fatalf("got %d paths, want 1", len(filtersOnly.Paths))
	}
	fp := filtersOnly.Paths[0]
	if fp.ID != "AP-CLOUD-ATLASSIAN-PUBLIC" || fp.Severity != "high" || strings.Contains(fp.Title, "Confluence") || !fp.BreakTheChain[0].Breaks {
		t.Fatalf("unexpected filters-only Atlassian path: %+v", fp)
	}
	assertCloudPathInvariants(t, filtersOnly)

	// Problem flag appends stale-reading notice.
	staleSvc := makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-STORAGE-PUBLIC", "Storage accounts allow anonymous access", "Turn off anonymous access.", "acct1"),
	)
	staleSvc.Problem = "timeout"
	staleRes := Analyze(Input{Cloud: []cloud.Service{staleSvc}})
	if len(staleRes.Paths) != 1 || !strings.Contains(staleRes.Paths[0].Likelihood, "last successful reading") {
		t.Fatalf("expected stale reading note, got %+v", staleRes.Paths)
	}
	assertCloudPathInvariants(t, staleRes)

	// Empty Wrong list on a Fail finding still produces valid plain English without double spaces or errors.
	emptyWrong := Analyze(Input{Cloud: []cloud.Service{
		makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-ACCESS-APPS", Problem: "An app is an owner", Fix: "Give the app a smaller role."}, Status: cloud.Fail, Found: "1 subscription."},
		),
		makeCloudService(cloud.DevOps, "Azure DevOps",
			cloud.Finding{Check: cloud.Check{ID: "DO-PROJECT-PUBLIC", Problem: "Anyone can read a project", Fix: "Change project visibility to private."}, Status: cloud.Fail, Found: "Public project."},
		),
	}})
	if len(emptyWrong.Paths) != 2 {
		t.Fatalf("got %d paths, want 2", len(emptyWrong.Paths))
	}
	for _, path := range emptyWrong.Paths {
		if path.ID == "AP-CLOUD-DEVOPS-PUBLIC" {
			if strings.Contains(path.Steps[0], "projects the affected resources") {
				t.Fatalf("awkward empty-Wrong phrasing: %q", path.Steps[0])
			}
			if path.Steps[0] != "One or more Azure DevOps projects can be opened without signing in." {
				t.Fatalf("unexpected empty-Wrong DevOps step: %q", path.Steps[0])
			}
		}
	}
	assertCloudPathInvariants(t, emptyWrong)

	// Proper nouns are preserved in Likelihood and Edges[0].Evidence.
	properRes := Analyze(Input{Cloud: []cloud.Service{
		makeCloudService(cloud.DevOps, "Azure DevOps",
			failFinding("DO-CONNECTION-OPEN", "Azure DevOps service connections are open to all pipelines", "Restrict service connections.", "Prod"),
		),
		makeCloudService(cloud.Atlassian, "Jira and Confluence",
			failFinding("AT-JIRA-PROJECTS", "Anyone can read Jira projects", "Remove Public from Browse projects.", "HELP"),
			failFinding("AT-CONFLUENCE-SPACES", "Confluence spaces are open to the internet", "Turn off anonymous access.", "ITOPS"),
		),
	}})
	for _, path := range properRes.Paths {
		switch path.ID {
		case "AP-CLOUD-DEVOPS-PIPELINE":
			if !strings.Contains(path.Likelihood, "Azure DevOps service connections") || !strings.Contains(path.Edges[0].Evidence, "Azure DevOps service connections") {
				t.Errorf("lost Azure DevOps casing: likelihood=%q evidence=%q", path.Likelihood, path.Edges[0].Evidence)
			}
		case "AP-CLOUD-ATLASSIAN-PUBLIC":
			if !strings.Contains(path.Likelihood, "anyone can read Jira projects") || !strings.Contains(path.Likelihood, "Confluence spaces") {
				t.Errorf("lost Jira/Confluence casing in likelihood: %q", path.Likelihood)
			}
			if !strings.Contains(path.Edges[0].Evidence, "Jira") || !strings.Contains(path.Edges[0].Evidence, "Confluence spaces") {
				t.Errorf("lost Jira/Confluence casing in evidence: %q", path.Edges[0].Evidence)
			}
		}
	}
	assertCloudPathInvariants(t, properRes)

	// AP-CLOUD-ATLASSIAN-PUBLIC BusinessRisk only describes the risks that actually failed.
	for _, tc := range []struct {
		name     string
		findings []cloud.Finding
		want     []string
		forbid   []string
	}{
		{
			name:     "write only",
			findings: []cloud.Finding{failFinding("AT-JIRA-WRITE", "Anyone can write in Jira", "Remove Public from Create work items.", "Public")},
			want:     []string{"spam", "untrusted work items"},
			forbid:   []string{"runbooks", "internal data", "phishing", "staff"},
		},
		{
			name:     "people only",
			findings: []cloud.Finding{failFinding("AT-JIRA-PEOPLE", "Anyone can look up your staff in Jira", "Remove Public from Browse users.", "Public")},
			want:     []string{"staff lists", "phishing"},
			forbid:   []string{"runbooks", "internal data", "spam", "untrusted"},
		},
		{
			name:     "filters only",
			findings: []cloud.Finding{failFinding("AT-JIRA-FILTERS", "Anyone can see saved searches in Jira", "Restrict filter sharing.", "Open")},
			want:     []string{"internal data"},
			forbid:   []string{"runbooks", "phishing", "staff", "spam", "untrusted"},
		},
		{
			name:     "confluence only",
			findings: []cloud.Finding{failFinding("AT-CONFLUENCE-SPACES", "Anyone can read Confluence spaces", "Turn off anonymous access.", "ITOPS")},
			want:     []string{"runbooks"},
			forbid:   []string{"phishing", "staff", "spam", "untrusted"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Atlassian, "Jira and Confluence", tc.findings...)}})
			if len(res.Paths) != 1 {
				t.Fatalf("got %d paths, want 1", len(res.Paths))
			}
			risk := res.Paths[0].BusinessRisk
			for _, w := range tc.want {
				if !strings.Contains(risk, w) {
					t.Errorf("BusinessRisk %q missing %q", risk, w)
				}
			}
			for _, b := range tc.forbid {
				if strings.Contains(risk, b) {
					t.Errorf("BusinessRisk %q should not mention %q", risk, b)
				}
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestDemoEstateWithSampleCloudMaintainsSeverityInvariants(t *testing.T) {
	in := sampleInput(t)
	in.Cloud = sampleCloudServices(t)
	res := Analyze(in)

	assertCloudPathInvariants(t, res)

	found := map[string]bool{}
	for _, p := range res.Paths {
		found[p.ID] = true
	}
	for _, id := range []string{
		"AP-CLOUD-AZURE-NET-REMOTE",
		"AP-CLOUD-AZURE-NET-DB",
		"AP-CLOUD-AZURE-STORAGE-PUBLIC",
		"AP-CLOUD-AZURE-OWNER-APP",
		"AP-CLOUD-DEVOPS-PUBLIC",
		"AP-CLOUD-DEVOPS-PIPELINE",
		"AP-CLOUD-ATLASSIAN-PUBLIC",
	} {
		if !found[id] {
			t.Errorf("expected %s on demo estate with sample cloud", id)
		}
	}
	if found["AP-CLOUD-AZURE-ACR-PUBLIC"] {
		t.Errorf("sample Azure container registry does not allow anonymous pull, so AP-CLOUD-AZURE-ACR-PUBLIC must not appear")
	}
	if found["AP-CLOUD-AZURE-DISK-PUBLIC"] {
		t.Errorf("sample Azure managed disks do not allow public access, so AP-CLOUD-AZURE-DISK-PUBLIC must not appear")
	}
	if found["AP-CLOUD-AZURE-NO-NSG"] {
		t.Errorf("sample Azure public NIC sits behind a subnet NSG, so AP-CLOUD-AZURE-NO-NSG must not appear")
	}
	if found["AP-CLOUD-AZURE-AKS-API"] {
		t.Errorf("sample Azure AKS cluster is private, so AP-CLOUD-AZURE-AKS-API must not appear")
	}
	if found["AP-CLOUD-AZURE-FRONTDOOR-WAF"] {
		t.Errorf("sample Azure Front Door WAF policy runs in Prevention mode, so AP-CLOUD-AZURE-FRONTDOOR-WAF must not appear")
	}
	if found["AP-CLOUD-AZURE-BACKUPVAULT-DELETE"] {
		t.Errorf("sample Azure Backup vault has soft delete enabled, so AP-CLOUD-AZURE-BACKUPVAULT-DELETE must not appear")
	}
	if s := res.Summary; s.CriticalPaths*2 > s.TotalPaths || s.MediumPaths == 0 {
		t.Errorf("severity distribution leaves too little room for critical paths: %+v", s)
	}
}

func TestCloudDiskPublicAndResetVotesVariants(t *testing.T) {
	// Empty Wrong list on AZ-DISK-PUBLIC produces clean wording without awkward placeholders.
	emptyDisk := Analyze(Input{Cloud: []cloud.Service{
		makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-DISK-PUBLIC", Problem: "Managed disks allow public network access", Fix: "Turn off public access."}, Status: cloud.Fail, Found: "Public disk."},
		),
	}})
	if len(emptyDisk.Paths) != 1 || emptyDisk.Paths[0].ID != "AP-CLOUD-AZURE-DISK-PUBLIC" {
		t.Fatalf("expected AP-CLOUD-AZURE-DISK-PUBLIC, got %+v", emptyDisk.Paths)
	}
	if dp := emptyDisk.Paths[0]; dp.Severity != "high" || !dp.BreakTheChain[0].Breaks || dp.Steps[0] != "Public network access is turned on for one or more Azure managed disks." {
		t.Fatalf("unexpected AP-CLOUD-AZURE-DISK-PUBLIC: %+v", dp)
	}
	assertCloudPathInvariants(t, emptyDisk)

	// Standalone DO-REPO-RESET-VOTES emits AP-CLOUD-DEVOPS-PIPELINE with Breaks=true.
	resetOnly := Analyze(Input{Cloud: []cloud.Service{
		makeCloudService(cloud.DevOps, "Azure DevOps",
			failFinding("DO-REPO-RESET-VOTES", "Pull request approvals do not reset when new commits are pushed", "Reset votes on new pushes.", "datasets"),
		),
	}})
	if len(resetOnly.Paths) != 1 || resetOnly.Paths[0].ID != "AP-CLOUD-DEVOPS-PIPELINE" || !resetOnly.Paths[0].BreakTheChain[0].Breaks {
		t.Fatalf("unexpected standalone DO-REPO-RESET-VOTES path: %+v", resetOnly.Paths)
	}
	assertCloudPathInvariants(t, resetOnly)

	// Compound DO-REPO-RESET-VOTES + DO-REPO-REVIEW requires both fixes.
	compoundIn := Input{Cloud: []cloud.Service{
		makeCloudService(cloud.DevOps, "Azure DevOps",
			failFinding("DO-REPO-REVIEW", "The main branch can be changed without a reviewer", "Require at least one reviewer.", "infra-repo"),
			failFinding("DO-REPO-RESET-VOTES", "Pull request approvals do not reset when new commits are pushed", "Reset votes on new pushes.", "datasets"),
		),
	}}
	compound := Analyze(compoundIn)
	if len(compound.Paths) != 1 || len(compound.Paths[0].NeedsAll) != 2 {
		t.Fatalf("expected 2 NeedsAll fixes, got %+v", compound.Paths)
	}
	pol := NormalizePolicy(nil)
	cp := compound.Paths[0]
	if !withFixes(compoundIn, pol, cp.BreakTheChain[0].change)[cp.ID] || !withFixes(compoundIn, pol, cp.BreakTheChain[1].change)[cp.ID] {
		t.Errorf("single fix unexpectedly broke compound path: %+v", cp)
	}
	if withFixes(compoundIn, pol, cp.BreakTheChain[0].change, cp.BreakTheChain[1].change)[cp.ID] {
		t.Errorf("both fixes failed to break compound path: %+v", cp)
	}
	assertCloudPathInvariants(t, compound)
}

func TestCloudFrontDoorWAFAndBackupVaultPaths(t *testing.T) {
	// Pass, NotKnown, and disconnected services never produce paths.
	nonFail := Analyze(Input{Cloud: []cloud.Service{
		makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-FRONTDOOR-WAF"}, Status: cloud.Pass},
			cloud.Finding{Check: cloud.Check{ID: "AZ-BACKUPVAULT-SOFTDELETE"}, Status: cloud.NotKnown},
		),
	}})
	if len(nonFail.Paths) != 0 {
		t.Fatalf("expected 0 paths for pass/not_known findings, got %+v", nonFail.Paths)
	}

	disconnected := Analyze(Input{Cloud: []cloud.Service{
		{
			ID: cloud.Azure, Name: "Azure", Connected: false,
			Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{
				failFinding("AZ-FRONTDOOR-WAF", "Front Door WAF disabled", "Enable Prevention mode.", "fdwaf-1"),
				failFinding("AZ-BACKUPVAULT-SOFTDELETE", "Backup vault soft delete off", "Turn on soft delete.", "bv-1"),
			}},
		},
	}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	// Failing checks produce proved attack paths whose remediation closes them cleanly.
	cases := []struct {
		name      string
		finding   cloud.Finding
		wantID    string
		wantSev   string
		wantEntry string
	}{
		{
			name:      "front door waf",
			finding:   failFinding("AZ-FRONTDOOR-WAF", "Front Door WAF policies are disabled or only detect attacks", "Set enabledState to Enabled and mode to Prevention.", "fdwaf-edge"),
			wantID:    "AP-CLOUD-AZURE-FRONTDOOR-WAF",
			wantSev:   "high",
			wantEntry: "internet",
		},
		{
			name:      "backup vault soft delete",
			finding:   failFinding("AZ-BACKUPVAULT-SOFTDELETE", "Azure Backup vaults have soft delete turned off", "Turn on Soft Delete.", "bv-prod"),
			wantID:    "AP-CLOUD-AZURE-BACKUPVAULT-DELETE",
			wantSev:   "high",
			wantEntry: "cloud_identity",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", tc.finding)}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%q entry=%q, want %q/%q", p.ID, p.Severity, p.EntryVector, tc.wantSev, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", p.ID, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", p.ID, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	// Empty Wrong lists still produce clean wording.
	empty := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-FRONTDOOR-WAF", Problem: "Front Door WAF disabled", Fix: "Enable Prevention mode."}, Status: cloud.Fail, Found: "Disabled."},
		cloud.Finding{Check: cloud.Check{ID: "AZ-BACKUPVAULT-SOFTDELETE", Problem: "Backup vault soft delete off", Fix: "Turn on Soft Delete."}, Status: cloud.Fail, Found: "Off."},
	)}})
	if len(empty.Paths) != 2 {
		t.Fatalf("expected 2 paths for empty Wrong lists, got %d", len(empty.Paths))
	}
	assertCloudPathInvariants(t, empty)
}

func TestDevOpsBuildValidationAndPublicBadgesAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantSev, wantEntry string
	}{
		{"DO-REPO-BUILD", "Pull requests can be merged without a build validation policy", "Require build validation.", "repo-nocheck", "AP-CLOUD-DEVOPS-BUILD-VALIDATION", "high", "cloud_identity"},
		{"DO-PIPELINE-BADGES", "Pipeline status badges are visible without signing in", "Disable anonymous status badges.", "proj-badges", "AP-CLOUD-DEVOPS-PUBLIC-BADGES", "medium", "internet"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		if res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", findings...)}}); len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.DevOps, Name: "Azure DevOps", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.DevOps, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure DevOps, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: unexpected path %+v", tc.id, p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected 0 remaining paths, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestDevOpsClassicPipelinesAndJobScopeAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID string
	}{
		{"DO-PIPELINE-CLASSIC", "Classic build or release pipelines can still be created", "Disable classic pipelines.", "proj-legacy", "AP-CLOUD-DEVOPS-CLASSIC-PIPELINES"},
		{"DO-PIPELINE-SCOPE", "Pipelines reach more than their own project", "Limit job authorisation scope.", "proj-wide", "AP-CLOUD-DEVOPS-JOB-SCOPE"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		if res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", findings...)}}); len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.DevOps, Name: "Azure DevOps", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.DevOps, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure DevOps, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != "cloud_identity" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: unexpected path %+v", tc.id, p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected 0 remaining paths, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestDevOpsForkApprovalPath(t *testing.T) {
	res := Analyze(Input{Cloud: []cloud.Service{
		makeCloudService(cloud.DevOps, "Azure DevOps",
			failFinding("DO-PIPELINE-FORK-APPROVAL", "Fork pull requests can trigger builds without a team member comment", "Require a team member comment before building forks.", "Open data"),
		),
	}})
	p := findPath(t, res, "AP-CLOUD-DEVOPS-PIPELINE")
	if p.EntryVector != "internet" {
		t.Fatalf("expected internet entry vector, got %q", p.EntryVector)
	}
	if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
		t.Fatalf("expected 1 proved remediation, got %+v", p.BreakTheChain)
	}
	if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
		t.Fatalf("expected Simulate to drop paths to 0, got %d", sim.After.TotalPaths)
	}
	assertCloudPathInvariants(t, res)
}

func TestAzureSQLMIPublicAttackPath(t *testing.T) {
	// Pass and not_known findings never emit a path.
	for _, st := range []string{cloud.Pass, cloud.NotKnown} {
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-SQLMI-NETWORK"}, Status: st},
		)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	// Disconnected Azure never emits a path.
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{
			failFinding("AZ-SQLMI-NETWORK", "SQL Managed Instances allow public connections", "Disable publicDataEndpointEnabled.", "sqlmi-prod"),
		}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-SQLMI-NETWORK", "SQL Managed Instances allow public connections", "Set publicDataEndpointEnabled to false.", "sqlmi-prod"),
	)}})
	p := findPath(t, res, "AP-CLOUD-AZURE-SQLMI-PUBLIC")
	if p.Severity != "critical" || p.EntryVector != "internet" {
		t.Fatalf("unexpected severity/entry: %s/%s", p.Severity, p.EntryVector)
	}
	if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
		t.Fatalf("expected 1 proved remediation, got %+v", p.BreakTheChain)
	}
	if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
		t.Fatalf("expected Simulate to drop paths to 0, got %d", sim.After.TotalPaths)
	}
	assertCloudPathInvariants(t, res)
	// Empty Wrong list still produces clean wording.
	empty := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-SQLMI-NETWORK", Problem: "SQL Managed Instances allow public connections", Fix: "Set publicDataEndpointEnabled to false."}, Status: cloud.Fail, Found: "Enabled."},
	)}})
	if len(empty.Paths) != 1 || empty.Paths[0].ID != "AP-CLOUD-AZURE-SQLMI-PUBLIC" {
		t.Fatalf("expected 1 path for empty Wrong list, got %+v", empty.Paths)
	}
	assertCloudPathInvariants(t, empty)
}

func TestAzureManagedHSMAndAPIMNetworkAttackPaths(t *testing.T) {
	// Pass and not_known findings never emit a path.
	for _, st := range []string{cloud.Pass, cloud.NotKnown} {
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-MHSM-NETWORK"}, Status: st},
			cloud.Finding{Check: cloud.Check{ID: "AZ-APIM-NETWORK"}, Status: st},
		)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	// Disconnected Azure never emits a path.
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{
			failFinding("AZ-MHSM-NETWORK", "Managed HSMs accept connections from everywhere", "Disable public network access.", "mhsm-prod"),
			failFinding("AZ-APIM-NETWORK", "API Management services allow public network access", "Disable public network access.", "apim-prod"),
		}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range []struct {
		name      string
		finding   cloud.Finding
		wantID    string
		wantSev   string
		wantEntry string
	}{
		{
			name:      "managed hsm network",
			finding:   failFinding("AZ-MHSM-NETWORK", "Managed HSMs accept connections from everywhere", "Disable public network access.", "mhsm-prod"),
			wantID:    "AP-CLOUD-AZURE-MHSM-NETWORK",
			wantSev:   "critical",
			wantEntry: "internet",
		},
		{
			name:      "apim network",
			finding:   failFinding("AZ-APIM-NETWORK", "API Management services allow public network access", "Disable public network access.", "apim-prod"),
			wantID:    "AP-CLOUD-AZURE-APIM-NETWORK",
			wantSev:   "high",
			wantEntry: "internet",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", tc.finding)}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got %s/%s, want %s/%s", p.ID, p.Severity, p.EntryVector, tc.wantSev, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", p.ID, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", p.ID, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
	empty := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-MHSM-NETWORK", Problem: "Managed HSMs accept connections from everywhere", Fix: "Disable public network access."}, Status: cloud.Fail, Found: "Enabled."},
		cloud.Finding{Check: cloud.Check{ID: "AZ-APIM-NETWORK", Problem: "API Management services allow public network access", Fix: "Disable public network access."}, Status: cloud.Fail, Found: "Enabled."},
	)}})
	if len(empty.Paths) != 2 {
		t.Fatalf("expected 2 paths for empty Wrong lists, got %d", len(empty.Paths))
	}
	assertCloudPathInvariants(t, empty)
}

func TestAzureContainerAppEnvAttackPath(t *testing.T) {
	// Pass, not_known and nothing findings never emit a path.
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-CONTAINERAPP-ENV-NETWORK"}, Status: st},
		)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	// Disconnected Azure never emits a path.
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{
			failFinding("AZ-CONTAINERAPP-ENV-NETWORK", "Container Apps environments allow public network access", "Disable public network access.", "cae-prod"),
		}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-CONTAINERAPP-ENV-NETWORK", "Container Apps environments allow public network access", "Disable public network access.", "cae-prod"),
	)}})
	p := findPath(t, res, "AP-CLOUD-AZURE-CONTAINERAPP-ENV")
	if p.Severity != "high" || p.EntryVector != "internet" {
		t.Fatalf("unexpected severity/entry: %s/%s", p.Severity, p.EntryVector)
	}
	if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
		t.Fatalf("expected 1 proved remediation, got %+v", p.BreakTheChain)
	}
	if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
		t.Fatalf("expected Simulate to drop paths to 0, got %d", sim.After.TotalPaths)
	}
	assertCloudPathInvariants(t, res)
	empty := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-CONTAINERAPP-ENV-NETWORK", Problem: "Container Apps environments allow public network access", Fix: "Disable public network access."}, Status: cloud.Fail, Found: "Enabled."},
	)}})
	if len(empty.Paths) != 1 || empty.Paths[0].ID != "AP-CLOUD-AZURE-CONTAINERAPP-ENV" {
		t.Fatalf("expected 1 path for empty Wrong list, got %+v", empty.Paths)
	}
	assertCloudPathInvariants(t, empty)
}

func TestAzureCosmosMetaWriteAndAKSNetPolicyAttackPaths(t *testing.T) {
	// Pass, not_known and nothing findings never emit a path.
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-COSMOS-META-WRITE"}, Status: st},
			cloud.Finding{Check: cloud.Check{ID: "AZ-AKS-NET-POLICY"}, Status: st},
		)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	// Disconnected Azure never emits a path.
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{
			failFinding("AZ-COSMOS-META-WRITE", "Cosmos DB accounts allow key-based metadata writes", "Set disableKeyBasedMetadataWriteAccess to true.", "cosmos-prod"),
			failFinding("AZ-AKS-NET-POLICY", "AKS clusters do not enforce pod-to-pod network policies", "Enable a network policy plugin.", "aks-prod"),
		}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range []struct {
		name      string
		finding   cloud.Finding
		wantID    string
		wantSev   string
		wantEntry string
	}{
		{
			name:      "cosmos metadata write",
			finding:   failFinding("AZ-COSMOS-META-WRITE", "Cosmos DB accounts allow key-based metadata writes", "Set disableKeyBasedMetadataWriteAccess to true.", "cosmos-prod"),
			wantID:    "AP-CLOUD-AZURE-COSMOS-KEY-WRITE",
			wantSev:   "high",
			wantEntry: "cloud_identity",
		},
		{
			name:      "aks network policy",
			finding:   failFinding("AZ-AKS-NET-POLICY", "AKS clusters do not enforce pod-to-pod network policies", "Enable a network policy plugin.", "aks-prod"),
			wantID:    "AP-CLOUD-AZURE-AKS-NET-POLICY",
			wantSev:   "high",
			wantEntry: "network",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", tc.finding)}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got %s/%s, want %s/%s", p.ID, p.Severity, p.EntryVector, tc.wantSev, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", p.ID, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", p.ID, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
	empty := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-COSMOS-META-WRITE", Problem: "Cosmos DB accounts allow key-based metadata writes", Fix: "Set disableKeyBasedMetadataWriteAccess to true."}, Status: cloud.Fail, Found: "Enabled."},
		cloud.Finding{Check: cloud.Check{ID: "AZ-AKS-NET-POLICY", Problem: "AKS clusters do not enforce pod-to-pod network policies", Fix: "Enable a network policy plugin."}, Status: cloud.Fail, Found: "None."},
	)}})
	if len(empty.Paths) != 2 {
		t.Fatalf("expected 2 paths for empty Wrong lists, got %d", len(empty.Paths))
	}
	assertCloudPathInvariants(t, empty)
}

func TestAzureVMSSUntrustedAttackPath(t *testing.T) {
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-VMSS-TRUSTED-LAUNCH"}, Status: st},
		)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{
			failFinding("AZ-VMSS-TRUSTED-LAUNCH", "Virtual machine scale sets do not enforce Trusted Launch", "Enable Trusted Launch.", "vmss-prod"),
		}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-VMSS-TRUSTED-LAUNCH", "Virtual machine scale sets do not enforce Trusted Launch", "Enable Trusted Launch.", "vmss-prod"),
	)}})
	p := findPath(t, res, "AP-CLOUD-AZURE-VMSS-UNTRUSTED")
	if p.Severity != "high" || p.EntryVector != "network" {
		t.Fatalf("unexpected severity/entry: %s/%s", p.Severity, p.EntryVector)
	}
	if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
		t.Fatalf("expected 1 proved remediation, got %+v", p.BreakTheChain)
	}
	if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
		t.Fatalf("expected Simulate to drop paths to 0, got %d", sim.After.TotalPaths)
	}
	assertCloudPathInvariants(t, res)
	empty := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-VMSS-TRUSTED-LAUNCH", Problem: "Virtual machine scale sets do not enforce Trusted Launch", Fix: "Enable Trusted Launch."}, Status: cloud.Fail, Found: "Standard."},
	)}})
	if len(empty.Paths) != 1 || empty.Paths[0].ID != "AP-CLOUD-AZURE-VMSS-UNTRUSTED" {
		t.Fatalf("expected 1 path for empty Wrong list, got %+v", empty.Paths)
	}
	assertCloudPathInvariants(t, empty)
}

func TestDevOpsVariableGroupAndEnvironmentAttackPaths(t *testing.T) {
	checkIDs := []string{"DO-VARIABLES-OPEN", "DO-ENV-OPEN", "DO-ENV-CHECKS"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.DevOps, Name: "Azure DevOps", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.DevOps, Findings: []cloud.Finding{
			failFinding("DO-VARIABLES-OPEN", "Any pipeline can read a variable group", "Restrict variable group permissions.", "records-release"),
			failFinding("DO-ENV-OPEN", "Any pipeline can deploy to an environment", "Restrict environment permissions.", "Production"),
			failFinding("DO-ENV-CHECKS", "An environment has no approval, branch or template check", "Add an enabled approval check.", "Production"),
		}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected DevOps, got %+v", disconnected.Paths)
	}
	for _, tc := range []struct {
		id      string
		problem string
		fix     string
		target  string
	}{
		{"DO-VARIABLES-OPEN", "Any pipeline can read a variable group", "Restrict variable group permissions.", "records-release"},
		{"DO-ENV-OPEN", "Any pipeline can deploy to an environment", "Restrict environment permissions.", "Production"},
		{"DO-ENV-CHECKS", "An environment has no approval, branch or template check", "Add an enabled approval check.", "Production"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, "AP-CLOUD-DEVOPS-PIPELINE")
			if p.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got entry=%q, want cloud_identity", tc.id, p.EntryVector)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestDevOpsConnectionChecksAndQueueOpenAttackPaths(t *testing.T) {
	checkIDs := []string{"DO-CONNECTION-CHECKS", "DO-QUEUE-OPEN"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.DevOps, Name: "Azure DevOps", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.DevOps, Findings: []cloud.Finding{
			failFinding("DO-CONNECTION-CHECKS", "A service connection has no approval, branch or template check", "Add an enabled approval check.", "Production subscription"),
			failFinding("DO-QUEUE-OPEN", "Any pipeline can run on a self-hosted agent pool", "Restrict agent pool permissions.", "Internal network agents"),
		}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected DevOps, got %+v", disconnected.Paths)
	}
	for _, tc := range []struct {
		id      string
		problem string
		fix     string
		target  string
	}{
		{"DO-CONNECTION-CHECKS", "A service connection has no approval, branch or template check", "Add an enabled approval check.", "Production subscription"},
		{"DO-QUEUE-OPEN", "Any pipeline can run on a self-hosted agent pool", "Restrict agent pool permissions.", "Internal network agents"},
		{"DO-QUEUE-CHECKS", "A self-hosted agent pool has no approval, branch or template check", "Add an enabled approval check.", "Internal network agents"},
		{"DO-VARIABLES-CHECKS", "A variable group has no approval, branch or template check", "Add an enabled approval check.", "records-release"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, "AP-CLOUD-DEVOPS-PIPELINE")
			if p.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got entry=%q, want cloud_identity", tc.id, p.EntryVector)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureSQLFirewallAndDevOpsSecureFileAttackPaths(t *testing.T) {
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		az := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", cloud.Finding{Check: cloud.Check{ID: "AZ-SQL-FIREWALL"}, Status: st})}})
		if len(az.Paths) != 0 {
			t.Fatalf("AZ-SQL-FIREWALL status %s emitted %d paths", st, len(az.Paths))
		}
		do := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps",
			cloud.Finding{Check: cloud.Check{ID: "DO-SECUREFILE-OPEN"}, Status: st},
			cloud.Finding{Check: cloud.Check{ID: "DO-SECUREFILE-CHECKS"}, Status: st},
		)}})
		if len(do.Paths) != 0 {
			t.Fatalf("DevOps secure file status %s emitted %d paths", st, len(do.Paths))
		}
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{
		{ID: cloud.Azure, Name: "Azure", Connected: false, Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{failFinding("AZ-SQL-FIREWALL", "SQL firewall open", "Remove rule.", "allow-all")}}},
		{ID: cloud.DevOps, Name: "Azure DevOps", Connected: false, Snapshot: &cloud.Snapshot{Service: cloud.DevOps, Findings: []cloud.Finding{
			failFinding("DO-SECUREFILE-OPEN", "Secure file open", "Restrict permissions.", "signing.pfx"),
			failFinding("DO-SECUREFILE-CHECKS", "Secure file unchecked", "Add approval.", "signing.pfx"),
		}}},
	}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected services, got %d", len(disconnected.Paths))
	}

	azRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-SQL-FIREWALL", "Azure SQL firewall rules allow all internet addresses or all Azure services", "Remove broad rules.", "allow-all"),
	)}})
	p := findPath(t, azRes, "AP-CLOUD-AZURE-SQL-FIREWALL")
	if p.Severity != "critical" || p.EntryVector != "internet" {
		t.Fatalf("unexpected severity/entry: %s/%s", p.Severity, p.EntryVector)
	}
	if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
		t.Fatalf("expected 1 proved remediation, got %+v", p.BreakTheChain)
	}
	if sim := Simulate(azRes, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
		t.Fatalf("expected Simulate to drop paths to 0, got %d", sim.After.TotalPaths)
	}
	assertCloudPathInvariants(t, azRes)

	emptySQL := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-SQL-FIREWALL", Problem: "Azure SQL firewall rules allow all internet addresses", Fix: "Remove broad rules."}, Status: cloud.Fail, Found: "0.0.0.0/0."},
	)}})
	if len(emptySQL.Paths) != 1 || emptySQL.Paths[0].ID != "AP-CLOUD-AZURE-SQL-FIREWALL" {
		t.Fatalf("expected 1 path for empty Wrong list, got %+v", emptySQL.Paths)
	}
	assertCloudPathInvariants(t, emptySQL)

	for _, tc := range []struct{ id, problem, fix, target string }{
		{"DO-SECUREFILE-OPEN", "Any pipeline can download a secure file", "Restrict secure file permissions.", "signing.pfx"},
		{"DO-SECUREFILE-CHECKS", "A secure file has no approval, branch or template check", "Add an enabled approval check.", "signing.pfx"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.DevOps, "Azure DevOps", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			dp := findPath(t, res, "AP-CLOUD-DEVOPS-PIPELINE")
			if dp.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got entry=%q, want cloud_identity", tc.id, dp.EntryVector)
			}
			if len(dp.BreakTheChain) != 1 || !dp.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, dp.BreakTheChain)
			}
			if sim := Simulate(res, []string{dp.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureSearchIoTBatchGrafanaAndRegistryExportAttackPaths(t *testing.T) {
	checkIDs := []string{"AZ-SEARCH-AUTH", "AZ-IOTHUB-AUTH", "AZ-BATCH-AUTH", "AZ-GRAFANA-APIKEY", "AZ-REGISTRY-EXPORT"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	for _, tc := range []struct {
		id, problem, fix, target, wantID string
	}{
		{"AZ-SEARCH-AUTH", "AI Search services allow local API key authentication", "Disable local keys.", "srch-01", "AP-CLOUD-AZURE-SEARCH-AUTH"},
		{"AZ-IOTHUB-AUTH", "IoT hubs allow local SAS keys", "Disable local keys.", "iot-01", "AP-CLOUD-AZURE-IOTHUB-AUTH"},
		{"AZ-BATCH-AUTH", "Batch accounts allow shared key authentication", "Remove SharedKey.", "batch-01", "AP-CLOUD-AZURE-BATCH-AUTH"},
		{"AZ-GRAFANA-APIKEY", "Managed Grafana workspaces allow API keys", "Disable API keys.", "amg-01", "AP-CLOUD-AZURE-GRAFANA-APIKEY"},
		{"AZ-REGISTRY-EXPORT", "Container registries allow image exports", "Disable exportPolicy.", "acr-01", "AP-CLOUD-AZURE-REGISTRY-EXPORT"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got sev=%s entry=%s, want high/cloud_identity", tc.id, p.Severity, p.EntryVector)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureSubnetNoNSGAndAMLManagedNetworkAttackPaths(t *testing.T) {
	checkIDs := []string{"AZ-SUBNET-NO-NSG", "AZ-AML-MANAGED-NET"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	for _, tc := range []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-SUBNET-NO-NSG", "Virtual network subnets have no network security group attached", "Attach NSG.", "vnet-01", "AP-CLOUD-AZURE-SUBNET-NO-NSG", "network"},
		{"AZ-AML-MANAGED-NET", "Machine Learning workspaces do not restrict managed network outbound access", "Set AllowOnlyApprovedOutbound.", "aml-01", "AP-CLOUD-AZURE-AML-MANAGED-NET", "cloud_identity"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureBackupImmutableSQLMIVMLogsAndEventGridAttackPaths(t *testing.T) {
	checkIDs := []string{"AZ-BACKUP-IMMUTABLE", "AZ-BACKUPVAULT-IMMUTABLE", "AZ-SQLMI-ENTRA", "AZ-VM-TRUSTED-LAUNCH", "AZ-LOGS-AUTH", "AZ-EVENTGRID-AUTH"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	for _, tc := range []struct {
		id, problem, fix, target, wantID, wantSev string
	}{
		{"AZ-BACKUP-IMMUTABLE", "Recovery Services vaults do not lock backup immutability", "Lock immutability.", "rsv-01", "AP-CLOUD-AZURE-BACKUP-IMMUTABLE", "critical"},
		{"AZ-BACKUPVAULT-IMMUTABLE", "Backup vaults do not lock backup immutability", "Lock immutability.", "bv-01", "AP-CLOUD-AZURE-BACKUP-IMMUTABLE", "critical"},
		{"AZ-SQLMI-ENTRA", "SQL Managed Instances allow SQL password authentication", "Enable Entra-only auth.", "sqlmi-01", "AP-CLOUD-AZURE-SQLMI-ENTRA", "high"},
		{"AZ-VM-TRUSTED-LAUNCH", "Virtual machines do not use Trusted Launch", "Enable Trusted Launch.", "vm-01", "AP-CLOUD-AZURE-VM-UNTRUSTED", "high"},
		{"AZ-LOGS-AUTH", "Log Analytics workspaces allow local key authentication", "Disable local auth.", "law-01", "AP-CLOUD-AZURE-LOGS-AUTH", "high"},
		{"AZ-EVENTGRID-AUTH", "Event Grid resources allow shared access keys", "Disable local keys.", "egt-01", "AP-CLOUD-AZURE-EVENTGRID-AUTH", "high"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got sev=%s entry=%s, want %s/cloud_identity", tc.id, p.Severity, p.EntryVector, tc.wantSev)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	// Combined Recovery Services + Backup vault immutability requires both fixes in NeedsAll.
	combined := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-BACKUP-IMMUTABLE", "Recovery Services vaults do not lock backup immutability", "Lock immutability on RSV.", "rsv-01"),
		failFinding("AZ-BACKUPVAULT-IMMUTABLE", "Backup vaults do not lock backup immutability", "Lock immutability on BV.", "bv-01"),
	)}})
	cp := findPath(t, combined, "AP-CLOUD-AZURE-BACKUP-IMMUTABLE")
	if len(cp.BreakTheChain) != 2 || cp.BreakTheChain[0].Breaks || cp.BreakTheChain[1].Breaks {
		t.Fatalf("expected neither single fix to close combined backup immutability path, got %+v", cp.BreakTheChain)
	}
	id0, id1 := cp.BreakTheChain[0].ID, cp.BreakTheChain[1].ID
	if !slices.Contains(cp.NeedsAll, id0) || !slices.Contains(cp.NeedsAll, id1) {
		t.Fatalf("expected NeedsAll to contain %q and %q, got %v", id0, id1, cp.NeedsAll)
	}
	if simOne := Simulate(combined, []string{id0}); simOne.After.TotalPaths != 1 {
		t.Fatalf("fixing one should leave path open, got %d", simOne.After.TotalPaths)
	}
	if simBoth := Simulate(combined, []string{id0, id1}); simBoth.After.TotalPaths != 0 {
		t.Fatalf("fixing both should close path, got %d", simBoth.After.TotalPaths)
	}
	assertCloudPathInvariants(t, combined)
}

func TestAzureWebCORSAndAIOutboundAttackPaths(t *testing.T) {
	checkIDs := []string{"AZ-WEB-CORS", "AZ-AI-OUTBOUND"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	for _, tc := range []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-WEB-CORS", "Web apps allow wildcard (*) CORS origins", "Replace wildcard CORS origins.", "app-01", "AP-CLOUD-AZURE-WEB-CORS", "internet"},
		{"AZ-AI-OUTBOUND", "AI services accounts allow unrestricted outbound network access", "Enable restrictOutboundNetworkAccess.", "oai-01", "AP-CLOUD-AZURE-AI-OUTBOUND", "cloud_identity"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureAutomationAppConfigDatabricksAndAKSRBACAttackPaths(t *testing.T) {
	checkIDs := []string{"AZ-AUTOMATION-AUTH", "AZ-APPCONFIG-AUTH", "AZ-DATABRICKS-NPIP", "AZ-AKS-AZURE-RBAC"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	for _, tc := range []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-AUTOMATION-AUTH", "Automation accounts allow local key authentication", "Disable local auth.", "aa-01", "AP-CLOUD-AZURE-AUTOMATION-AUTH", "cloud_identity"},
		{"AZ-APPCONFIG-AUTH", "App Configuration stores allow local access key authentication", "Disable local keys.", "appcs-01", "AP-CLOUD-AZURE-APPCONFIG-AUTH", "cloud_identity"},
		{"AZ-DATABRICKS-NPIP", "Databricks workspaces assign public IP addresses to compute clusters", "Enable no public IP.", "dbw-01", "AP-CLOUD-AZURE-DATABRICKS-NPIP", "internet"},
		{"AZ-AKS-AZURE-RBAC", "AKS clusters do not enable managed Microsoft Entra ID with Azure RBAC", "Enable Azure RBAC.", "aks-01", "AP-CLOUD-AZURE-AKS-AZURE-RBAC", "cloud_identity"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureDiskSnapshotAttackPaths(t *testing.T) {
	checkIDs := []string{"AZ-SNAPSHOT-PUBLIC", "AZ-SNAPSHOT-ENTRA-AUTH"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	for _, tc := range []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-SNAPSHOT-PUBLIC", "Disk snapshots allow public network access", "Set networkAccessPolicy to DenyAll.", "snap-01", "AP-CLOUD-AZURE-SNAPSHOT-PUBLIC", "internet"},
		{"AZ-SNAPSHOT-ENTRA-AUTH", "Disk snapshots allow exports without Entra ID authorisation", "Set dataAccessAuthMode to AzureActiveDirectory.", "snap-01", "AP-CLOUD-AZURE-SNAPSHOT-AUTH", "cloud_identity"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureVMSSHPasswordAndDiskAuthAttackPaths(t *testing.T) {
	checkIDs := []string{"AZ-VM-SSH-PASSWORD", "AZ-VMSS-SSH-PASSWORD", "AZ-DISK-ENTRA-AUTH"}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, id := range checkIDs {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{
			failFinding("AZ-VM-SSH-PASSWORD", "Linux VMs allow SSH passwords", "Disable password auth.", "vm-lin-01"),
			failFinding("AZ-VMSS-SSH-PASSWORD", "Linux scale sets allow SSH passwords", "Disable password auth.", "vmss-lin-01"),
			failFinding("AZ-DISK-ENTRA-AUTH", "Managed disks do not require Entra ID auth", "Set dataAccessAuthMode.", "disk-01"),
		}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-VM-SSH-PASSWORD", "Linux virtual machines allow SSH password authentication", "Disable SSH password auth.", "vm-lin-01", "AP-CLOUD-AZURE-VM-SSH-PASSWORD", "network"},
		{"AZ-VMSS-SSH-PASSWORD", "Linux virtual machine scale sets allow SSH password authentication", "Disable SSH password auth.", "vmss-lin-01", "AP-CLOUD-AZURE-VM-SSH-PASSWORD", "network"},
		{"AZ-DISK-ENTRA-AUTH", "Managed disks allow shared access signature uploads and downloads without Entra ID authorisation", "Set dataAccessAuthMode to AzureActiveDirectory.", "disk-01", "AP-CLOUD-AZURE-DISK-AUTH", "cloud_identity"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	// Combined VM and VMSS SSH password findings require both fixes in NeedsAll.
	combined := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-VM-SSH-PASSWORD", "Linux virtual machines allow SSH password authentication", "Disable SSH password auth.", "vm-lin-01"),
		failFinding("AZ-VMSS-SSH-PASSWORD", "Linux virtual machine scale sets allow SSH password authentication", "Disable SSH password auth.", "vmss-lin-01"),
	)}})
	cp := findPath(t, combined, "AP-CLOUD-AZURE-VM-SSH-PASSWORD")
	if len(cp.BreakTheChain) != 2 || cp.BreakTheChain[0].Breaks || cp.BreakTheChain[1].Breaks {
		t.Fatalf("expected neither single fix to close combined SSH path, got %+v", cp.BreakTheChain)
	}
	id0, id1 := cp.BreakTheChain[0].ID, cp.BreakTheChain[1].ID
	if !slices.Contains(cp.NeedsAll, id0) || !slices.Contains(cp.NeedsAll, id1) {
		t.Fatalf("expected NeedsAll to contain %q and %q, got %v", id0, id1, cp.NeedsAll)
	}
	if simOne := Simulate(combined, []string{id0}); simOne.After.TotalPaths != 1 {
		t.Fatalf("fixing one should leave path open, got %d", simOne.After.TotalPaths)
	}
	if simBoth := Simulate(combined, []string{id0, id1}); simBoth.After.TotalPaths != 0 {
		t.Fatalf("fixing both should close path, got %d", simBoth.After.TotalPaths)
	}
	assertCloudPathInvariants(t, combined)

	// Empty Wrong lists still produce valid plain-English paths.
	empty := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-VM-SSH-PASSWORD", Problem: "Linux virtual machines allow SSH password authentication", Fix: "Disable SSH password auth."}, Status: cloud.Fail, Found: "1 VM."},
		cloud.Finding{Check: cloud.Check{ID: "AZ-DISK-ENTRA-AUTH", Problem: "Managed disks allow access without Entra ID authorisation", Fix: "Set dataAccessAuthMode."}, Status: cloud.Fail, Found: "1 disk."},
	)}})
	if len(empty.Paths) != 2 {
		t.Fatalf("expected 2 paths for empty Wrong lists, got %d", len(empty.Paths))
	}
	assertCloudPathInvariants(t, empty)
}

func TestAzureLogicAppAKSRBACRedisAndMHSMPurgeAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-LOGICAPP-TRIGGERS", "Logic App HTTP triggers accept requests from any or broad internet addresses", "Restrict Trigger access control to specific IP ranges.", "la-open-01", "AP-CLOUD-AZURE-LOGICAPP-TRIGGERS", "internet"},
		{"AZ-AKS-RBAC", "AKS clusters have Kubernetes RBAC turned off", "Recreate the cluster with Kubernetes RBAC enabled.", "aks-norbac-01", "AP-CLOUD-AZURE-AKS-RBAC", "cloud_identity"},
		{"AZ-REDIS-SSL", "Redis caches leave unencrypted port 6379 open", "Turn off non-SSL port access on the Redis cache.", "redis-plain-01", "AP-CLOUD-AZURE-REDIS-PLAINTEXT", "network"},
		{"AZ-MHSM-PURGE", "Managed HSMs can be wiped permanently right away", "Turn on purge protection on the Managed HSM.", "mhsm-nopurge-01", "AP-CLOUD-AZURE-MHSM-PURGE", "cloud_identity"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	// Empty Wrong lists on all four findings still produce valid plain-English paths.
	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}

func TestAzureRedisAuthStorageSASAndSQLOutboundAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-REDIS-AUTH", "Redis caches allow shared access key authentication", "Disable access key authentication on Redis caches.", "redis-open-01", "AP-CLOUD-AZURE-REDIS-AUTH", "cloud_identity"},
		{"AZ-STORAGE-SAS-POLICY", "Storage accounts allow long-lived or unrestricted SAS tokens", "Configure a SAS expiration policy of 7 days or less.", "acctsas01", "AP-CLOUD-AZURE-STORAGE-SAS", "internet"},
		{"AZ-SQL-OUTBOUND", "SQL servers allow unrestricted outbound network access", "Enable outbound network restrictions on SQL servers.", "sql-outbound-01", "AP-CLOUD-AZURE-SQL-OUTBOUND", "cloud_identity"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}

func TestAzureVaultPurgeStorageReplicationMessagingAIAndSynapseAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-VAULT-PURGE", "Key vaults can be purged permanently", "Turn on purge protection.", "kv-nopurge-01", "AP-CLOUD-AZURE-VAULT-PURGE", "cloud_identity"},
		{"AZ-STORAGE-CROSS-TENANT", "Storage accounts allow cross-tenant object replication", "Turn off cross-tenant replication.", "acctrep01", "AP-CLOUD-AZURE-STORAGE-CROSS-TENANT", "cloud_identity"},
		{"AZ-MESSAGING-AUTH", "Service Bus or Event Hubs namespaces allow local SAS key authentication", "Disable local SAS keys.", "sb-sas-01", "AP-CLOUD-AZURE-MESSAGING-AUTH", "cloud_identity"},
		{"AZ-AI-AUTH", "AI services accounts allow local API key authentication", "Disable local API keys.", "ai-keys-01", "AP-CLOUD-AZURE-AI-AUTH", "cloud_identity"},
		{"AZ-SYNAPSE-ENTRA", "Synapse workspaces allow local SQL passwords", "Require Entra ID-only authentication.", "syn-pw-01", "AP-CLOUD-AZURE-SYNAPSE-ENTRA", "cloud_identity"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}

func TestAzureOSSDBFirewallAndACIPublicAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantSev, wantEntry string
	}{
		{"AZ-OSSDB-FIREWALL", "PostgreSQL or MySQL firewall rules allow all internet addresses or all Azure services", "Remove broad firewall rules.", "pg-open-rule", "AP-CLOUD-AZURE-OSSDB-FIREWALL", "critical", "internet"},
		{"AZ-ACI-PUBLIC", "Container Instances expose a public IP address", "Move container group to private VNet IP.", "aci-pub-01", "AP-CLOUD-AZURE-ACI-PUBLIC", "high", "internet"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want %s/%s", tc.id, p.Severity, p.EntryVector, tc.wantSev, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}

func TestAzureDatabaseEntraAndVaultRBACAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-SQL-ENTRA", "SQL servers accept passwords", "Require Entra ID-only authentication.", "sql-pw-01", "AP-CLOUD-AZURE-SQL-ENTRA", "cloud_identity"},
		{"AZ-PG-ENTRA-ONLY", "PostgreSQL flexible servers allow password authentication", "Require Entra ID-only authentication.", "pg-pw-01", "AP-CLOUD-AZURE-PG-ENTRA", "cloud_identity"},
		{"AZ-COSMOS-KEYS", "Cosmos DB accounts allow master key sign-in", "Disable local master keys.", "cosmos-keys-01", "AP-CLOUD-AZURE-COSMOS-KEYS", "cloud_identity"},
		{"AZ-VAULT-RBAC", "Key vaults use legacy access policies instead of Azure RBAC", "Enable Azure RBAC.", "kv-policy-01", "AP-CLOUD-AZURE-VAULT-RBAC", "cloud_identity"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}

func TestAzureStorageCopyScopeSQLDBGeoBackupAndAPIMCiphersAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-STORAGE-COPY-SCOPE", "Storage accounts allow copy operations from any external storage account", "Set allowedCopyScope to AAD.", "st-open", "AP-CLOUD-AZURE-STORAGE-COPY-SCOPE", "cloud_identity"},
		{"AZ-SQL-DB-GEO-BACKUP", "Azure SQL databases use local or zone-only backup storage redundancy", "Set backup redundancy to Geo.", "sql-1/db-local", "AP-CLOUD-AZURE-SQL-DB-GEO-BACKUP", "cloud_identity"},
		{"AZ-APIM-CIPHERS", "API Management services allow the 3DES cipher suite or backend SSL 3.0", "Disable 3DES and backend SSL 3.0.", "apim-3des", "AP-CLOUD-AZURE-APIM-CIPHERS", "network"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		if res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}}); len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: unexpected path %+v", tc.id, p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected 0 remaining paths, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureWebBasicAuthVaultRetentionAndRegistrySoftDeleteAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-WEB-BASIC-AUTH", "Web apps allow FTP or SCM basic publishing credentials", "Disable basic publishing credentials.", "app-open/ftp", "AP-CLOUD-AZURE-WEB-BASIC-AUTH", "internet"},
		{"AZ-VAULT-RETENTION", "Key vaults retain soft-deleted items for fewer than 90 days", "Set softDeleteRetentionInDays to 90.", "kv-short-01", "AP-CLOUD-AZURE-VAULT-RETENTION", "cloud_identity"},
		{"AZ-REGISTRY-SOFTDELETE", "Container registries do not retain soft-deleted images and artefacts", "Enable softDeletePolicy.", "acr-off-01", "AP-CLOUD-AZURE-REGISTRY-SOFTDELETE", "cloud_identity"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		if res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}}); len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: unexpected path %+v", tc.id, p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected 0 remaining paths, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureStorageOAuthAndOSSDBBackupAttackPaths(t *testing.T) {
	t.Run("storage OAuth single finding", func(t *testing.T) {
		for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", cloud.Finding{Check: cloud.Check{ID: "AZ-STORAGE-OAUTH"}, Status: st})}})
			if len(res.Paths) != 0 {
				t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
			}
		}
		disconnected := Analyze(Input{Cloud: []cloud.Service{{
			ID: cloud.Azure, Name: "Azure", Connected: false,
			Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{failFinding("AZ-STORAGE-OAUTH", "Storage accounts default to shared key authorisation in the Azure portal", "Default to Entra ID.", "stlegacy01")}},
		}}})
		if len(disconnected.Paths) != 0 {
			t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding("AZ-STORAGE-OAUTH", "Storage accounts default to shared key authorisation in the Azure portal", "Default to Entra ID.", "stlegacy01"))}})
		p := findPath(t, res, "AP-CLOUD-AZURE-STORAGE-OAUTH")
		if p.Severity != "high" || p.EntryVector != "cloud_identity" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	t.Run("OSSDB backup single and combined NeedsAll", func(t *testing.T) {
		cases := []struct {
			id, problem, fix, target string
		}{
			{"AZ-PGMYSQL-BACKUP", "PostgreSQL or MySQL servers keep backups for fewer than 14 days", "Set retention to 14 days.", "pg-short-01"},
			{"AZ-OSSDB-GEO-BACKUP", "PostgreSQL or MySQL servers have geo-redundant backups turned off", "Enable geo-redundant backups.", "pg-local-01"},
		}
		for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
			var findings []cloud.Finding
			for _, tc := range cases {
				findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
			}
			if res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}}); len(res.Paths) != 0 {
				t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
			}
		}
		disconnected := Analyze(Input{Cloud: []cloud.Service{{
			ID: cloud.Azure, Name: "Azure", Connected: false,
			Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{
				failFinding(cases[0].id, cases[0].problem, cases[0].fix, cases[0].target),
				failFinding(cases[1].id, cases[1].problem, cases[1].fix, cases[1].target),
			}},
		}}})
		if len(disconnected.Paths) != 0 {
			t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
		}
		for _, tc := range cases {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, "AP-CLOUD-AZURE-OSSDB-BACKUP")
			if p.Severity != "high" || p.EntryVector != "cloud_identity" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: unexpected path %+v", tc.id, p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected 0 remaining paths, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		}

		combined := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
			failFinding(cases[0].id, cases[0].problem, cases[0].fix, cases[0].target),
			failFinding(cases[1].id, cases[1].problem, cases[1].fix, cases[1].target),
		)}})
		cp := findPath(t, combined, "AP-CLOUD-AZURE-OSSDB-BACKUP")
		if len(cp.BreakTheChain) != 2 || cp.BreakTheChain[0].Breaks || cp.BreakTheChain[1].Breaks {
			t.Fatalf("expected neither single fix to close combined OSSDB backup path, got %+v", cp.BreakTheChain)
		}
		id0, id1 := cp.BreakTheChain[0].ID, cp.BreakTheChain[1].ID
		if !slices.Contains(cp.NeedsAll, id0) || !slices.Contains(cp.NeedsAll, id1) {
			t.Fatalf("expected NeedsAll to contain %q and %q, got %v", id0, id1, cp.NeedsAll)
		}
		if simOne := Simulate(combined, []string{id0}); simOne.After.TotalPaths != 1 {
			t.Fatalf("fixing one should leave path open, got %d", simOne.After.TotalPaths)
		}
		if simBoth := Simulate(combined, []string{id0, id1}); simBoth.After.TotalPaths != 0 {
			t.Fatalf("fixing both should close path, got %d", simBoth.After.TotalPaths)
		}
		assertCloudPathInvariants(t, combined)
	})
}

func TestAzureBastionLinkLinuxPatchAndUnmanagedDiskAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-BASTION-SHAREABLE-LINK", "Azure Bastion hosts allow shareable links to internal virtual machines", "Disable shareable links.", "bas-open-01", "AP-CLOUD-AZURE-BASTION-LINK", "internet"},
		{"AZ-VM-LINUX-PATCH-MODE", "Linux virtual machines leave OS patching on ImageDefault instead of AutomaticByPlatform", "Enable AutomaticByPlatform.", "vm-lnx-01", "AP-CLOUD-AZURE-VM-LINUX-PATCH", "cloud_identity"},
		{"AZ-VM-MANAGED-DISK", "Virtual machines still use unmanaged OS disks stored as blob VHDs", "Convert to managed disks.", "vm-vhd-01", "AP-CLOUD-AZURE-VM-UNMANAGED-DISK", "cloud_identity"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		if res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}}); len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: unexpected path %+v", tc.id, p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected 0 remaining paths, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureDefenderIntegrationsAttackPath(t *testing.T) {
	cases := []struct {
		id, problem, fix, target string
	}{
		{"AZ-DEFENDER-MDE", "Defender for Cloud integration with Microsoft Defender for Endpoint is turned off", "Enable WDATP.", "sub-nomde-01"},
		{"AZ-DEFENDER-MDA", "Defender for Cloud integration with Microsoft Defender for Cloud Apps is turned off", "Enable MCAS.", "sub-nomda-01"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		if res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}}); len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, "AP-CLOUD-AZURE-DEFENDER-INTEGRATIONS")
			if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: unexpected path %+v", tc.id, p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected 0 remaining paths, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	combined := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding(cases[0].id, cases[0].problem, cases[0].fix, cases[0].target),
		failFinding(cases[1].id, cases[1].problem, cases[1].fix, cases[1].target),
	)}})
	cp := findPath(t, combined, "AP-CLOUD-AZURE-DEFENDER-INTEGRATIONS")
	if len(cp.BreakTheChain) != 2 || cp.BreakTheChain[0].Breaks || cp.BreakTheChain[1].Breaks {
		t.Fatalf("expected neither single fix to close combined Defender integrations path, got %+v", cp.BreakTheChain)
	}
	id0, id1 := cp.BreakTheChain[0].ID, cp.BreakTheChain[1].ID
	if !slices.Contains(cp.NeedsAll, id0) || !slices.Contains(cp.NeedsAll, id1) {
		t.Fatalf("expected NeedsAll to contain %q and %q, got %v", id0, id1, cp.NeedsAll)
	}
	if simOne := Simulate(combined, []string{id0}); simOne.After.TotalPaths != 1 {
		t.Fatalf("fixing one should leave path open, got %d", simOne.After.TotalPaths)
	}
	if simBoth := Simulate(combined, []string{id0, id1}); simBoth.After.TotalPaths != 0 {
		t.Fatalf("fixing both should close path, got %d", simBoth.After.TotalPaths)
	}
	assertCloudPathInvariants(t, combined)
}

func TestAzureAKSNodeOSImageCleanerAndCosmosBackupAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID string
	}{
		{"AZ-AKS-NODE-OS-UPGRADE", "AKS clusters leave node OS upgrades disabled or unmanaged", "Set nodeOSUpgradeChannel.", "aks-oldos-01", "AP-CLOUD-AZURE-AKS-NODE-OS-UPGRADE"},
		{"AZ-AKS-IMAGE-CLEANER", "AKS clusters do not remove stale unused container images from nodes", "Enable Image Cleaner.", "aks-staleimg-01", "AP-CLOUD-AZURE-AKS-IMAGE-CLEANER"},
		{"AZ-COSMOS-CONTINUOUS-BACKUP", "Cosmos DB accounts use periodic backups instead of continuous point-in-time backup", "Enable Continuous backup.", "cosmos-periodic-01", "AP-CLOUD-AZURE-COSMOS-BACKUP"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got sev=%s entry=%s, want high/cloud_identity", tc.id, p.Severity, p.EntryVector)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureAKSUpgradeLogsRetentionAndDefenderAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID string
	}{
		{"AZ-AKS-AUTO-UPGRADE", "AKS clusters have automatic upgrades turned off", "Enable upgradeChannel.", "aks-stale-01", "AP-CLOUD-AZURE-AKS-AUTO-UPGRADE"},
		{"AZ-LOGS-RETENTION", "Log Analytics workspaces retain logs for less than 90 days", "Increase retention to 90 days.", "law-short-01", "AP-CLOUD-AZURE-LOGS-RETENTION"},
		{"AZ-DEFENDER-ARM", "Defender for Resource Manager is turned off", "Enable Defender for ARM.", "sub-noarm-01", "AP-CLOUD-AZURE-DEFENDER-ARM"},
		{"AZ-DEFENDER-CSPM", "Defender Cloud Security Posture Management is on the Free tier", "Enable Standard CSPM.", "sub-nocspm-01", "AP-CLOUD-AZURE-DEFENDER-CSPM"},
		{"AZ-DEFENDER-CONTACTS", "Defender for Cloud has no security contact or alert notifications turned off", "Configure security contacts.", "sub-nocontact-01", "AP-CLOUD-AZURE-DEFENDER-CONTACTS"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got sev=%s entry=%s, want high/cloud_identity", tc.id, p.Severity, p.EntryVector)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureAKSHTTPRoutingAppConfigPurgeAndKustoOutboundAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantSev, wantEntry string
	}{
		{"AZ-AKS-HTTP-ROUTING", "AKS clusters enable the legacy HTTP application routing add-on", "Disable httpApplicationRouting.", "aks-routing-01", "AP-CLOUD-AZURE-AKS-HTTP-ROUTING", "high", "internet"},
		{"AZ-APPCONFIG-PURGE", "App Configuration stores allow deleted stores to be permanently purged immediately", "Enable purge protection.", "appcs-nopurge-01", "AP-CLOUD-AZURE-APPCONFIG-PURGE", "high", "cloud_identity"},
		{"AZ-KUSTO-OUTBOUND", "Data Explorer clusters allow unrestricted outbound network access", "Restrict outbound access.", "kusto-egress-01", "AP-CLOUD-AZURE-KUSTO-OUTBOUND", "high", "cloud_identity"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want %s/%s", tc.id, p.Severity, p.EntryVector, tc.wantSev, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}
}

func TestAzureAKSPolicyAppInsightsMapsVaultSoftDeleteAndActivityAlertsAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID string
	}{
		{"AZ-AKS-AZURE-POLICY", "AKS clusters do not run the Azure Policy add-on", "Enable Azure Policy add-on.", "aks-nopolicy-01", "AP-CLOUD-AZURE-AKS-AZURE-POLICY"},
		{"AZ-APPINSIGHTS-AUTH", "Application Insights components allow local authentication", "Disable local auth.", "appi-keys-01", "AP-CLOUD-AZURE-APPINSIGHTS-AUTH"},
		{"AZ-MAPS-AUTH", "Azure Maps accounts allow shared key or SAS authentication", "Disable local keys.", "maps-keys-01", "AP-CLOUD-AZURE-MAPS-AUTH"},
		{"AZ-VAULT-SOFTDELETE", "Key vaults do not turn on soft delete", "Enable soft delete.", "kv-nosoft-01", "AP-CLOUD-AZURE-VAULT-SOFTDELETE"},
		{"AZ-ACTIVITY-ALERTS", "Critical Azure control-plane changes lack enabled subscription Activity Log alerts", "Create Activity Log alerts.", "sub-noalerts-01", "AP-CLOUD-AZURE-ACTIVITY-ALERTS"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got sev=%s entry=%s, want high/cloud_identity", tc.id, p.Severity, p.EntryVector)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}

func TestAzureAKSRunCommandNodePublicIPAndSynapseExfilAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-AKS-RUN-COMMAND", "AKS clusters leave API server Run Command enabled", "Disable Run Command.", "aks-runcmd-01", "AP-CLOUD-AZURE-AKS-RUN-COMMAND", "cloud_identity"},
		{"AZ-AKS-NODE-PUBLIC-IP", "AKS node pools assign public IP addresses directly to cluster nodes", "Disable node public IPs.", "aks-pubnode-01", "AP-CLOUD-AZURE-AKS-NODE-PUBLIC-IP", "internet"},
		{"AZ-SYNAPSE-EXFILTRATION", "Synapse workspaces do not enable data exfiltration protection", "Enable exfiltration protection.", "syn-exfil-01", "AP-CLOUD-AZURE-SYNAPSE-EXFILTRATION", "cloud_identity"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}

func TestAzureAKSDefenderWorkloadIDSignalRBotAndACSAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID string
	}{
		{"AZ-AKS-DEFENDER", "AKS clusters do not enable the Microsoft Defender threat detection sensor", "Enable Defender sensor.", "aks-nosensor-01", "AP-CLOUD-AZURE-AKS-DEFENDER"},
		{"AZ-AKS-WORKLOAD-IDENTITY", "AKS clusters do not enable OIDC issuer and Entra Workload Identity", "Enable Workload Identity.", "aks-nowi-01", "AP-CLOUD-AZURE-AKS-WORKLOAD-ID"},
		{"AZ-SIGNALR-AUTH", "SignalR services allow local access keys", "Disable local keys.", "sigr-keys-01", "AP-CLOUD-AZURE-SIGNALR-AUTH"},
		{"AZ-BOT-AUTH", "Azure Bot services allow local key authentication", "Disable local keys.", "bot-keys-01", "AP-CLOUD-AZURE-BOT-AUTH"},
		{"AZ-ACS-AUTH", "Azure Communication Services allow local key authentication", "Disable local keys.", "acs-keys-01", "AP-CLOUD-AZURE-ACS-AUTH"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		findings = append(findings, cloud.Finding{Check: cloud.Check{ID: "AZ-WEBPUBSUB-AUTH"}, Status: st})
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != "cloud_identity" {
				t.Fatalf("%s: got sev=%s entry=%s, want high/cloud_identity", tc.id, p.Severity, p.EntryVector)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	combined := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-SIGNALR-AUTH", "SignalR services allow local access keys", "Disable SignalR local keys.", "sigr-keys-01"),
		failFinding("AZ-WEBPUBSUB-AUTH", "Web PubSub services allow local access keys", "Disable Web PubSub local keys.", "wps-keys-01"),
	)}})
	cp := findPath(t, combined, "AP-CLOUD-AZURE-SIGNALR-AUTH")
	if len(cp.BreakTheChain) != 2 || cp.BreakTheChain[0].Breaks || cp.BreakTheChain[1].Breaks {
		t.Fatalf("expected neither single fix to close combined SignalR/Web PubSub path, got %+v", cp.BreakTheChain)
	}
	id0, id1 := cp.BreakTheChain[0].ID, cp.BreakTheChain[1].ID
	if !slices.Contains(cp.NeedsAll, id0) || !slices.Contains(cp.NeedsAll, id1) {
		t.Fatalf("expected NeedsAll to contain %q and %q, got %v", id0, id1, cp.NeedsAll)
	}
	if simOne := Simulate(combined, []string{id0}); simOne.After.TotalPaths != 1 {
		t.Fatalf("fixing one should leave path open, got %d", simOne.After.TotalPaths)
	}
	if simBoth := Simulate(combined, []string{id0, id1}); simBoth.After.TotalPaths != 0 {
		t.Fatalf("fixing both should close path, got %d", simBoth.After.TotalPaths)
	}
	assertCloudPathInvariants(t, combined)

	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}

func TestAzureVMPatchingAttackPath(t *testing.T) {
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
			cloud.Finding{Check: cloud.Check{ID: "AZ-VM-PATCH-MODE"}, Status: st},
			cloud.Finding{Check: cloud.Check{ID: "AZ-VMSS-AUTO-UPGRADE"}, Status: st},
		)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: []cloud.Finding{failFinding("AZ-VM-PATCH-MODE", "manual", "Enable auto patching.", "vm-win-01")}},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	single := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-VM-PATCH-MODE", "Windows virtual machines do not have automatic OS patching enabled", "Enable auto patching.", "vm-win-01"),
	)}})
	sp := findPath(t, single, "AP-CLOUD-AZURE-VM-PATCHING")
	if sp.Severity != "high" || sp.EntryVector != "network" || len(sp.BreakTheChain) != 1 || !sp.BreakTheChain[0].Breaks {
		t.Fatalf("unexpected single path: %+v", sp)
	}
	if sim := Simulate(single, []string{sp.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
		t.Fatalf("expected Simulate to drop paths to 0, got %d", sim.After.TotalPaths)
	}
	if probs := kqlcheck.Problems(sp.DefenderKQL); len(probs) > 0 {
		t.Fatalf("KQL problems: %v", probs)
	}
	assertCloudPathInvariants(t, single)

	combined := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		failFinding("AZ-VM-PATCH-MODE", "Windows virtual machines do not have automatic OS patching enabled", "Enable auto patching.", "vm-win-01"),
		failFinding("AZ-VMSS-AUTO-UPGRADE", "Virtual machine scale sets have automatic OS image upgrades turned off", "Enable VMSS auto upgrades.", "vmss-01"),
	)}})
	cp := findPath(t, combined, "AP-CLOUD-AZURE-VM-PATCHING")
	if len(cp.BreakTheChain) != 2 || cp.BreakTheChain[0].Breaks || cp.BreakTheChain[1].Breaks {
		t.Fatalf("expected neither single fix to close combined patching path, got %+v", cp.BreakTheChain)
	}
	id0, id1 := cp.BreakTheChain[0].ID, cp.BreakTheChain[1].ID
	if !slices.Contains(cp.NeedsAll, id0) || !slices.Contains(cp.NeedsAll, id1) {
		t.Fatalf("expected NeedsAll to contain %q and %q, got %v", id0, id1, cp.NeedsAll)
	}
	if simOne := Simulate(combined, []string{id0}); simOne.After.TotalPaths != 1 {
		t.Fatalf("fixing one should leave path open, got %d", simOne.After.TotalPaths)
	}
	if simBoth := Simulate(combined, []string{id0, id1}); simBoth.After.TotalPaths != 0 {
		t.Fatalf("fixing both should close path, got %d", simBoth.After.TotalPaths)
	}
	assertCloudPathInvariants(t, combined)

	empty := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure",
		cloud.Finding{Check: cloud.Check{ID: "AZ-VMSS-AUTO-UPGRADE", Problem: "Automatic OS image upgrades off", Fix: "Enable auto upgrade."}, Status: cloud.Fail, Found: "1 scale set."},
	)}})
	if len(empty.Paths) != 1 {
		t.Fatalf("expected 1 path for empty Wrong list, got %d", len(empty.Paths))
	}
	assertCloudPathInvariants(t, empty)
}

func TestAzureAKSLocalAccountsRegistryAdminSFTPAndFirewallAttackPaths(t *testing.T) {
	cases := []struct {
		id, problem, fix, target, wantID, wantEntry string
	}{
		{"AZ-AKS-LOCAL-ACCOUNTS", "AKS clusters leave local cluster admin accounts enabled", "Disable local admin accounts.", "aks-local-01", "AP-CLOUD-AZURE-AKS-LOCAL-ACCOUNTS", "cloud_identity"},
		{"AZ-REGISTRY-ADMIN", "Container registries have a shared administrator", "Disable shared admin user.", "acradmin01", "AP-CLOUD-AZURE-REGISTRY-ADMIN", "cloud_identity"},
		{"AZ-STORAGE-SFTP", "Storage accounts allow SFTP or local user sign-in", "Disable SFTP and local users.", "acctsftp01", "AP-CLOUD-AZURE-STORAGE-SFTP", "internet"},
		{"AZ-FIREWALL-THREATINTEL", "Azure Firewalls do not set Threat Intelligence to Deny mode", "Set Threat Intelligence mode to Deny.", "afw-alert-01", "AP-CLOUD-AZURE-FIREWALL-THREATINTEL", "network"},
	}
	for _, st := range []string{cloud.Pass, cloud.NotKnown, cloud.Nothing} {
		var findings []cloud.Finding
		for _, tc := range cases {
			findings = append(findings, cloud.Finding{Check: cloud.Check{ID: tc.id}, Status: st})
		}
		res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", findings...)}})
		if len(res.Paths) != 0 {
			t.Fatalf("status %s emitted %d paths: %+v", st, len(res.Paths), res.Paths)
		}
	}
	var discFindings []cloud.Finding
	for _, tc := range cases {
		discFindings = append(discFindings, failFinding(tc.id, tc.problem, tc.fix, tc.target))
	}
	disconnected := Analyze(Input{Cloud: []cloud.Service{{
		ID: cloud.Azure, Name: "Azure", Connected: false,
		Snapshot: &cloud.Snapshot{Service: cloud.Azure, Findings: discFindings},
	}}})
	if len(disconnected.Paths) != 0 {
		t.Fatalf("expected 0 paths for disconnected Azure, got %+v", disconnected.Paths)
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", failFinding(tc.id, tc.problem, tc.fix, tc.target))}})
			p := findPath(t, res, tc.wantID)
			if p.Severity != "high" || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%s entry=%s, want high/%s", tc.id, p.Severity, p.EntryVector, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", tc.id, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", tc.id, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", tc.id, probs)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	var emptyFindings []cloud.Finding
	for _, tc := range cases {
		emptyFindings = append(emptyFindings, cloud.Finding{
			Check:  cloud.Check{ID: tc.id, Problem: tc.problem, Fix: tc.fix},
			Status: cloud.Fail,
			Found:  "1 resource.",
		})
	}
	emptyRes := Analyze(Input{Cloud: []cloud.Service{makeCloudService(cloud.Azure, "Azure", emptyFindings...)}})
	if len(emptyRes.Paths) != len(cases) {
		t.Fatalf("expected %d paths for empty Wrong lists, got %d", len(cases), len(emptyRes.Paths))
	}
	assertCloudPathInvariants(t, emptyRes)
}
