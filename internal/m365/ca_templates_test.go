package m365

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBuildConditionalAccessTemplatesAlwaysReportOnlyAndBreakGlassSafe(t *testing.T) {
	snap := buildDemoSnapshot()
	templates := BuildConditionalAccessTemplates(snap)
	if len(templates) != 10 {
		t.Fatalf("expected 10 Conditional Access baseline templates, got %d", len(templates))
	}
	for _, tpl := range templates {
		if tpl.GraphPayload["state"] != "enabledForReportingButNotEnforced" {
			t.Fatalf("template %s MUST default to Report-Only mode, got %v", tpl.ID, tpl.GraphPayload["state"])
		}
		if !tpl.BreakGlassSafe {
			t.Fatalf("template %s must enforce break-glass exclusion placeholder", tpl.ID)
		}
		conds, ok := tpl.GraphPayload["conditions"].(map[string]any)
		if !ok {
			t.Fatalf("template %s missing conditions block", tpl.ID)
		}
		users, ok := conds["users"].(map[string]any)
		if !ok || users["excludeGroups"] == nil {
			t.Fatalf("template %s missing break-glass excludeGroups", tpl.ID)
		}
	}
}

func TestRenderConditionalAccessDeployPS1EnforcesBreakGlassAndReportOnly(t *testing.T) {
	snap := buildDemoSnapshot()
	templates := BuildConditionalAccessTemplates(snap)
	script := RenderConditionalAccessDeployPS1("Southern Cross Health AU", templates)

	for _, mustContain := range []string{
		"SupportsShouldProcess = $true",
		"[Parameter(Mandatory = $true",
		"$BreakGlassGroupId",
		"enabledForReportingButNotEnforced",
		"Connect-MgGraph",
		"Policy.ReadWrite.ConditionalAccess",
		"CA-BASE-01",
		"CA-BASE-05",
		"CA-BASE-06",
		"CA-BASE-08",
		"CA-BASE-10",
		"@odata.nextLink",
		"Southern Cross Health AU",
	} {
		if !strings.Contains(script, mustContain) {
			t.Fatalf("expected CA PowerShell deployer to contain %q", mustContain)
		}
	}
	if strings.Contains(script, "\u2014") {
		t.Fatalf("CA PowerShell deployer must not contain em dashes")
	}
	if strings.Contains(script, `"state": "enabled"`) {
		t.Fatalf("CA PowerShell deployer must never force enabled enforcement state")
	}
}

func TestAPolicyIsNotBelievedBecauseOfItsName(t *testing.T) {
	snap := buildDemoSnapshot()
	snap.ConditionalAccess.LegacyAuthBlocked = false
	snap.ConditionalAccess.SignInRiskEnforced = false
	snap.ConditionalAccess.AdminSessionEnforced = false
	snap.ConditionalAccess.RegSecurityInfoEnforced = false
	snap.ConditionalAccess.UserRiskEnforced = false
	snap.ConditionalAccess.DeviceCodeFlowBlocked = false
	snap.ConditionalAccess.TokenProtectionEnforced = false
	snap.ConditionalAccess.Policies = append(snap.ConditionalAccess.Policies,
		CAPolicy{ID: "ca-info-name", DisplayName: "Security Info Registration Policy", State: "enabled"},
		CAPolicy{ID: "ca-freq-name", DisplayName: "Admin Sign-In Frequency Policy", State: "enabled"},
		CAPolicy{ID: "ca-name-only", DisplayName: "Windows Token Protection Policy", State: "enabled"},
	)
	status := func(id string) ConditionalAccessTemplate {
		for _, tpl := range BuildConditionalAccessTemplates(snap) {
			if tpl.ID == id {
				return tpl
			}
		}
		t.Fatal("no template", id)
		return ConditionalAccessTemplate{}
	}
	// The sample tenant has an enabled policy called "Block Legacy Authentication Protocols".
	if got := status("CA-BASE-01").StatusInTenant; got != "missing" {
		t.Errorf("a policy that does not block legacy sign-in everywhere was reported as %s", got)
	}
	if got := status("CA-BASE-02").StatusInTenant; got != "report_only" {
		t.Errorf("the report-only policy for administrators was reported as %s", got)
	}
	for _, id := range []string{"CA-BASE-04", "CA-BASE-05", "CA-BASE-06", "CA-BASE-08", "CA-BASE-09", "CA-BASE-10"} {
		if got := status(id).StatusInTenant; got != "missing" {
			t.Errorf("%s was trusted by name instead of real judging: %s", id, got)
		}
	}
	snap.Coverage[AreaConditionalAccess] = AreaStatus{Status: AreaNoPermission}
	for _, id := range []string{"CA-BASE-01", "CA-BASE-04", "CA-BASE-05", "CA-BASE-06", "CA-BASE-08", "CA-BASE-09", "CA-BASE-10"} {
		if got := status(id).StatusInTenant; got != "unknown" {
			t.Errorf("%s was reported as %s without reading Conditional Access", id, got)
		}
	}
}

// A template has to do what it says: Numbat reads it back the way it reads any other policy, once it is turned on.
func TestTheTemplatesDoWhatTheySay(t *testing.T) {
	turnOn := func(ids ...string) *Snapshot {
		var on []string
		for _, tpl := range BuildConditionalAccessTemplates(nil) {
			if slices.Contains(ids, tpl.ID) {
				tpl.GraphPayload["state"] = "enabled"
				raw, err := json.Marshal(tpl.GraphPayload)
				if err != nil {
					t.Fatal(err)
				}
				on = append(on, string(raw))
			}
		}
		if len(on) != len(ids) {
			t.Fatalf("%d of %v", len(on), ids)
		}
		return syncTenant(t, withEmergency(map[string]string{
			graph1 + "identity/conditionalAccess/policies":                              policies(on...),
			graph1 + "groups/<BREAK_GLASS_EXCLUSION_GROUP_OBJECT_ID>/transitiveMembers": `{"value":[{"id":"bg-1"},{"id":"bg-2"}]}`,
		}), nil)
	}
	for id, check := range map[string]string{
		"CA-BASE-01": "M365-CA-LEGACY-AUTH", "CA-BASE-02": "M365-CA-PRMFA-ADMINS", "CA-BASE-04": "M365-CA-SIGNIN-RISK", "CA-BASE-05": "M365-CA-REG-SECURITY-INFO", "CA-BASE-07": "M365-CA-MFA-EVERYONE", "CA-BASE-09": "M365-CA-USER-RISK", "CA-BASE-10": "M365-CA-DEVICE-CODE-FLOW",
	} {
		if f := finding(turnOn(id), check); f.Status != "pass" {
			t.Errorf("%s does not pass its own check: %+v", id, f)
		}
	}
	// CA-BASE-08 and CA-BASE-06 have session controls only, so emergency accounts are recognised from an accompanying grant-control policy.
	if f := finding(turnOn("CA-BASE-02", "CA-BASE-08"), "M365-CA-ADMIN-SESSION"); f.Status != "pass" {
		t.Errorf("CA-BASE-08 does not pass its own check alongside CA-BASE-02: %+v", f)
	}
	if f := finding(turnOn("CA-BASE-02", "CA-BASE-06"), "M365-CA-TOKEN-PROTECTION"); f.Status != "pass" {
		t.Errorf("CA-BASE-06 does not pass its own check alongside CA-BASE-02: %+v", f)
	}

	for _, tpl := range BuildConditionalAccessTemplates(nil) {
		users := tpl.GraphPayload["conditions"].(map[string]any)["users"].(map[string]any)
		if left, _ := users["excludeRoles"].([]string); users["includeUsers"] != nil && !slices.Contains(left, directorySyncRoleID) {
			t.Errorf("%s would stop the account that syncs your directory", tpl.ID)
		}
		conditions := tpl.GraphPayload["conditions"].(map[string]any)
		clients, _ := conditions["clientAppTypes"].([]string)
		if len(clients) == 0 {
			t.Errorf("%s does not say which client apps it is for, and Microsoft requires that", tpl.ID)
		}
		session, _ := tpl.GraphPayload["sessionControls"].(map[string]any)
		apps, _ := conditions["applications"].(map[string]any)["includeApplications"].([]string)
		if session["secureSignInSession"] != nil && (slices.Contains(clients, "browser") || slices.Contains(clients, "all") || len(session) != 1 || slices.Contains(apps, "Office365")) {
			t.Errorf("%s would block Teams on the web: %v", tpl.ID, tpl.GraphPayload)
		}
		if session["persistentBrowser"] != nil && !slices.Equal(apps, []string{"All"}) {
			t.Errorf("%s: how long a browser stays signed in can only be set for all apps", tpl.ID)
		}
		if (session["secureSignInSession"] != nil) != strings.Contains(tpl.GraphEndpoint, "/beta/") {
			t.Errorf("%s goes to %s, and only the beta version has token protection", tpl.ID, tpl.GraphEndpoint)
		}
		if session["signInFrequency"] != nil && users["includeUsers"] != nil {
			t.Errorf("%s asks everyone to sign in again, not only administrators", tpl.ID)
		}
	}
}

func TestTheScriptAddsWhatIsMissingAndNothingElse(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("needs PowerShell")
	}
	templates := BuildConditionalAccessTemplates(nil)
	dir := t.TempDir()
	script, sent := filepath.Join(dir, "deploy.ps1"), filepath.Join(dir, "sent.txt")
	if err := os.WriteFile(script, []byte(RenderConditionalAccessDeployPS1("Example", templates)), 0o600); err != nil {
		t.Fatal(err)
	}
	// Two pages of policies, and one that is on the second page already has the name of a template.
	there := templates[3].GraphPayload["displayName"].(string)
	stubs := `
function global:Get-Module { 'Microsoft.Graph.Authentication' }
function global:Connect-MgGraph { }
function global:Invoke-MgGraphRequest { param($Method, $Uri, $ContentType, $Body)
  if ($env:REFUSE -and $Body -like "*$env:REFUSE*") { throw 'Microsoft Entra ID P2 is missing' }
  if ($Method -eq 'GET' -and $Uri -like '*/v1.0/*') { throw 'this version leaves policies out' }
  if ($Method -eq 'POST' -and ($Body -like '*secureSignInSession*') -ne ($Uri -like '*/beta/*')) { throw "wrong version: $Uri" }
  if ($Method -eq 'POST') { Add-Content -Path '` + sent + `' -Value ($Body | ConvertFrom-Json | ConvertTo-Json -Depth 20 -Compress); return }
  if ($Uri -like '*page2*') { return @{ value = @(@{ displayName = '` + there + `'; state = 'enabled' }) } }
  return @{ value = @(@{ displayName = 'Something else'; state = 'enabled' }); '@odata.nextLink' = 'https://graph.microsoft.com/page2' }
}
`
	run := func(args string) (string, []string) {
		_ = os.Remove(sent)
		out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", stubs+"& '"+script+"' "+args+"; exit $LASTEXITCODE").CombinedOutput()
		if refused := os.Getenv("REFUSE") != ""; (err != nil) != refused {
			t.Fatalf("%v\n%s", err, out)
		}
		raw, _ := os.ReadFile(sent)
		return string(out), strings.FieldsFunc(string(raw), func(r rune) bool { return r == '\n' || r == '\r' })
	}
	const group = "11111111-2222-3333-4444-555555555555"
	if out, bodies := run("-BreakGlassGroupId " + group + " -OnlyMissing $false -WhatIf"); len(bodies) != 0 {
		t.Errorf("a trial run changed something: %v\n%s", bodies, out)
	}
	out, bodies := run("-BreakGlassGroupId " + group + " -OnlyMissing $false")
	if len(bodies) != len(templates)-1 {
		t.Fatalf("%d policies were added, not %d\n%s", len(bodies), len(templates)-1, out)
	}
	for _, body := range bodies {
		var p struct {
			DisplayName string `json:"displayName"`
			State       string `json:"state"`
			Conditions  struct {
				ClientAppTypes []string `json:"clientAppTypes"`
				Users          struct {
					ExcludeGroups []string `json:"excludeGroups"`
				} `json:"users"`
			} `json:"conditions"`
		}
		if err := json.Unmarshal([]byte(body), &p); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		if p.State != "enabledForReportingButNotEnforced" || p.DisplayName == there || len(p.Conditions.ClientAppTypes) == 0 || !slices.Equal(p.Conditions.Users.ExcludeGroups, []string{group}) {
			t.Errorf("%+v", p)
		}
	}

	// One that Microsoft refuses must not stop the ones after it, and the script has to say so.
	t.Setenv("REFUSE", "signInRiskLevels")
	out, bodies = run("-BreakGlassGroupId " + group + " -OnlyMissing $false")
	if len(bodies) != len(templates)-2 || !strings.Contains(out, "[FAILED] CA-BASE-04: Microsoft Entra ID P2 is missing") || !strings.Contains(out, "These were not added: CA-BASE-04.") {
		t.Errorf("%d policies were added\n%s", len(bodies), out)
	}
}

func TestTheNameOfAnOrganisationCannotRunInTheScript(t *testing.T) {
	script := RenderConditionalAccessDeployPS1("Smith & Sons #>\r\nWrite-Output 'it ran' <# $(whoami)", nil)
	head, _, _ := strings.Cut(script, ".DESCRIPTION")
	if strings.Contains(head, "#>") || strings.Count(head, "\n") != 3 || !strings.Contains(head, "for Smith & Sons Write-Output 'it ran' (whoami).") {
		t.Errorf("%s", head)
	}
}
