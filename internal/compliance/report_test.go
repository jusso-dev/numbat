package compliance

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

var everySection = ReportOptions{Audience: "technical", IncludeCloud: true, IncludeAttackPaths: true, IncludeDeviceMatrix: true, IncludeVulnQueue: true, IncludeM365: true, IncludeAuditProof: true}

func reportRig(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatal(err)
	}
	ve := vuln.NewEngine(st)
	if _, err := ve.LoadBundledFeeds(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := ve.EvaluateEstate(ctx); err != nil {
		t.Fatal(err)
	}
	mc := m365.NewDemoConnector(st)
	if _, err := mc.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	log := audit.NewLogger(st.DB())
	if _, err := log.Record(ctx, audit.RecordInput{ActorEmail: "a@example.org", Action: "test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(st, ve, mc, log)
	services := cloud.NewConnector(st, cloud.Config{})
	services.UseSample()
	e.SetCloud(services)
	return e, st
}

func TestAReportHasTheCloudSettings(t *testing.T) {
	e, st := reportRig(t)
	board := everySection
	board.Audience = "board"
	b, short := render(t, e, board)
	_, full := render(t, e, everySection)
	if got := strings.Join(b.Summary, " "); !strings.Contains(got, "settings that Numbat checked in Azure, Azure DevOps and Jira and Confluence need attention. 2 are critical.") {
		t.Error(got)
	}
	for _, want := range []string{">Cloud settings</h2>", "<h3>Azure DevOps</h3>", "Anyone can read Confluence spaces", "IT operations runbooks", "These are the 5 most serious of"} {
		if !strings.Contains(short, want) {
			t.Errorf("the board report has no %q", want)
		}
	}
	const fix = "turn off Allow Blob anonymous access"
	if strings.Contains(short, fix) || !strings.Contains(full, fix) {
		t.Error("what to do belongs in the report for assessors")
	}
	if strings.Contains(strings.Join(b.Limits, " "), "were not connected, so how they are set up") {
		t.Error("they are connected")
	}
	raw, err := RenderReportCSV(b)
	if err != nil || !strings.Contains(string(raw), "cloud_setting,Azure,AZ-STORAGE-PUBLIC,fail,high,Storage accounts allow anonymous access,") {
		t.Errorf("%v\n%s", err, raw)
	}

	// What nobody knows is said beside what is fine, and never counted with it.
	unknown := cloud.Finding{Check: cloud.Check{Title: "Projects are private", Severity: "high"}, Status: cloud.NotKnown, Found: "2 of 3 projects do not say.", Unsure: []cloud.Resource{{Name: "Portal"}}, UnsureTotal: 2}
	fine := cloud.Finding{Check: cloud.Check{Title: "Pipelines stay at home", Severity: "low"}, Status: cloud.Pass}
	b.Audience, b.Cloud = "technical", []cloud.Service{{Name: "Azure DevOps", Connected: true, Snapshot: &cloud.Snapshot{SyncedAt: time.Now(), Findings: []cloud.Finding{unknown, fine}}}}
	page, err := RenderReportHTML(b)
	if err != nil || !strings.Contains(string(page), "No setting is known to be wrong, 1 is as it should be, and 1 is not known.") || !strings.Contains(string(page), "<td>2 of 3 projects do not say. Portal and 1 more</td>") {
		t.Errorf("%v\n%s", err, page[bytes.Index(page, []byte(">Cloud settings</h2>")):][:900])
	}
	if got := cloudInShort(b.Cloud); got != "0 of the 2 settings that Numbat checked in Azure DevOps need attention. 1 is not known." {
		t.Error(got)
	}

	// Nobody has connected anything. That is not the same as nothing being wrong.
	e.SetCloud(cloud.NewConnector(st, cloud.Config{}))
	b, full = render(t, e, everySection)
	if strings.Contains(full, ">Cloud settings</h2>") || !strings.Contains(strings.Join(b.Limits, " "), "Azure, Azure DevOps, Jira and Confluence were not connected") || strings.Contains(strings.Join(b.Summary, " "), "settings that Numbat checked") {
		t.Errorf("%v\n%v", b.Summary, b.Limits)
	}
	// One is connected, and has never answered.
	e.SetCloud(cloud.NewConnector(st, cloud.Config{Atlassian: cloud.AtlassianConfig{Site: "https://agency.example"}}))
	b, full = render(t, e, everySection)
	if !strings.Contains(full, "It could not be read yet.") || !strings.Contains(strings.Join(b.Limits, " "), "Jira and Confluence is connected, and could not be read yet") {
		t.Errorf("%v", b.Limits)
	}
	if raw, err := RenderCloudCSV(b.Cloud); err != nil || !strings.Contains(string(raw), "Jira and Confluence,,,,,not read,") {
		t.Errorf("%v\n%s", err, raw)
	}
}

func render(t *testing.T, e *Engine, opts ReportOptions) (*ReportBundle, string) {
	t.Helper()
	b, err := e.BuildReport(context.Background(), "assessor@example.org", opts)
	if err != nil {
		t.Fatal(err)
	}
	html, err := RenderReportHTML(b)
	if err != nil {
		t.Fatal(err)
	}
	if dir := os.Getenv("NUMBAT_REPORT_DIR"); dir != "" { // to look at one
		_ = os.WriteFile(dir+"/report-"+opts.Audience+".html", html, 0o644)
	}
	return b, string(html)
}

func TestTheBoardGetsAShortReportInPlainWords(t *testing.T) {
	e, st := reportRig(t)
	ctx := context.Background()
	if err := st.UpsertAttackPathAssignment(ctx, &store.AttackPathAssignment{PathID: "AP-CLOUD-ENTRA-TIER0", OwnerEmail: "identity@example.org", Status: "open", DueAt: time.Now().Add(-48 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	board := everySection
	board.Audience = "board"
	b, html := render(t, e, board)
	_, full := render(t, e, everySection)

	for _, want := range []string{"In short", "Do these first", "What could happen today", "Essential Eight: Maturity Level 0", "Who is responsible", "Overdue", "Most urgent updates", "What this report does not cover", "not a certification"} {
		if !strings.Contains(html, want) {
			t.Errorf("the board report has no %q", want)
		}
	}
	for _, detail := range []string{">Essential Eight requirements</h2>", "Australian ISM controls", ">Endpoints</h2>", "ATT&amp;CK", "Contents</h3>"} {
		if strings.Contains(html, detail) {
			t.Errorf("the board report has %q, which belongs in the full one", detail)
		}
		if !strings.Contains(full, detail) {
			t.Errorf("the full report has no %q", detail)
		}
	}
	text := regexp.MustCompile(`(?s)<style>.*?</style>|<[^>]+>`).ReplaceAllString(html, " ")
	if found := regexp.MustCompile(`Sovereign|Choke|Crown Jewel|ARTEX|Real-Risk|Zero-Trust|KEV|-&gt;|\x{2014}|%!|&lt;nil`).FindString(text); found != "" {
		t.Errorf("the board report has %q", found)
	}
	if words := len(strings.Fields(text)); words > 1500 {
		t.Errorf("the board report has %d words", words)
	}
	if got := strings.Join(b.Summary, " "); !strings.Contains(got, "fewer than on") || !strings.Contains(got, "someone outside could do it today") {
		t.Errorf("the summary does not say where things stand: %s", got)
	}
}

func TestAReportSaysWhatItCouldNotSee(t *testing.T) {
	e, st := reportRig(t)
	ctx := context.Background()
	devices, _ := st.ListDevices(ctx, false)
	if _, err := st.DB().Exec(`UPDATE devices SET last_seen_at = ? WHERE id = ?`, time.Now().Add(-30*24*time.Hour).UTC().Format(time.RFC3339), devices[0].ID); err != nil {
		t.Fatal(err)
	}
	snap, err := e.m365.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snap.Coverage[m365.AreaMFA] = m365.AreaStatus{Status: "failed"}
	raw, _ := json.Marshal(snap)
	if _, err := st.DB().Exec(`UPDATE m365_snapshots SET snapshot_json = ?`, string(raw)); err != nil {
		t.Fatal(err)
	}
	b, html := render(t, e, everySection)
	limits := strings.Join(b.Limits, " ")
	for _, want := range []string{"1 endpoint has not reported", "could not be read: mfa registration", "requirements have no evidence"} {
		if !strings.Contains(limits, want) {
			t.Errorf("the report does not admit %q: %s", want, limits)
		}
	}
	if !strings.Contains(html, "<td>Registered for MFA</td><td>Not checked</td>") {
		t.Error("an area that was not read should be shown as not checked, never as 0%")
	}
}

func TestTheReportOnlyHoldsWhatWasAskedFor(t *testing.T) {
	e, _ := reportRig(t)
	b, html := render(t, e, ReportOptions{Audience: "technical", Frameworks: []string{"iso-27001"}})
	headings := regexp.MustCompile(`<h2[^>]*>[^<]+`).FindAllString(html, -1)
	for _, heading := range []string{"Essential Eight", "Attack paths", "Updates to install", "Endpoints", "Microsoft 365", "audit log"} {
		if len(headings) < 3 || strings.Contains(strings.Join(headings, " "), heading) {
			t.Errorf("the report has %q, which was not asked for: %q", heading, headings)
		}
	}
	if len(b.Compliance.Frameworks) != 1 || !strings.Contains(html, "ISO/IEC 27001:2022 controls") {
		t.Error("the report should have only ISO 27001")
	}
}

func TestTheContentsLeadToEverySection(t *testing.T) {
	e, _ := reportRig(t)
	_, html := render(t, e, everySection)
	sections := regexp.MustCompile(`<h2 id="([^"]+)">(.*?)</h2>`).FindAllStringSubmatch(html, -1)
	if len(sections) < 12 || strings.Contains(html, "<h2>") {
		t.Fatalf("%d sections", len(sections))
	}
	for _, s := range sections {
		if strings.Count(html, `<li><a href="#`+s[1]+`">`+s[2]+`</a></li>`) != 1 {
			t.Errorf("the contents do not lead to %q", s[2])
		}
	}
}

// What somebody calls a report ends up in the footer of each page, which is a part of its style sheet.
func TestATitleCannotChangeAReport(t *testing.T) {
	e, _ := reportRig(t)
	opts := everySection
	opts.Title = `"; } body { display: none } </style><h2>Nothing to see</h2><script>alert(1)</script>`
	_, html := render(t, e, opts)
	_, style, _ := strings.Cut(html, "<style>")
	style, _, _ = strings.Cut(style, "</style>")
	if strings.Contains(style, "display: none }") || !strings.Contains(style, "counter(pages)") {
		t.Errorf("the title got into the style sheet:\n%s", style)
	}
	if strings.Contains(html, "<script") || strings.Contains(html, ">Nothing to see<") {
		t.Error("the title got into the page")
	}
}

func TestAReportSaysWhatAnAgentCouldNotRead(t *testing.T) {
	e, st := reportRig(t)
	ctx := t.Context()
	for _, d := range []*store.Device{
		{ID: "blind", Hostname: "BLIND", OS: "windows", OSName: "Windows 11", LastSeenAt: time.Now(), CreatedAt: time.Now(), SecurityPosture: protocol.SecurityPosture{FailedSections: []string{protocol.SectionEncryption, protocol.SectionAntivirus, protocol.SectionUpdates}}},
		{ID: "new", Hostname: "NEWCOMER", OS: "windows", OSName: "windows", CreatedAt: time.Now()},
	} {
		if err := st.UpsertDevice(ctx, d, ""); err != nil {
			t.Fatal(err)
		}
	}
	b, html := render(t, e, everySection)
	for name, want := range map[string]string{
		"BLIND":    `<td>Not known</td><td>Not known</td><td class="n">Not known</td><td class="n">0</td>`,
		"NEWCOMER": `<td>Not known</td><td>Not known</td><td class="n">Not known</td><td class="n">Not known</td><td class="id">Not yet</td>`,
	} {
		_, row, _ := strings.Cut(html, "<strong>"+name+"</strong>")
		row, _, _ = strings.Cut(row, "</tr>")
		if !strings.Contains(row, want) {
			t.Errorf("%s: %s", name, row)
		}
	}
	if limits := strings.Join(b.Limits, " "); !strings.Contains(limits, "1 endpoint has enrolled and not reported yet") || strings.Contains(limits, "at least a week") {
		t.Error(limits)
	}
}

func TestEvidencePackChecksOut(t *testing.T) {
	e, _ := reportRig(t)
	raw, err := e.BuildEvidencePack(context.Background(), "assessor@example.org", everySection)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		r, _ := f.Open()
		files[strings.TrimPrefix(f.Name, evidenceFolder)], _ = io.ReadAll(r)
	}
	manifest := strings.Split(strings.TrimSpace(string(files["MANIFEST.sha256"])), "\n")
	if len(manifest) != len(files)-1 {
		t.Fatalf("the manifest lists %d of %d files", len(manifest), len(files)-1)
	}
	for _, line := range manifest {
		sum, name, _ := strings.Cut(line, "  ")
		if got := fmt.Sprintf("%x", sha256.Sum256(files[name])); got != sum {
			t.Errorf("%s does not match the manifest", name)
		}
		if len(files[name]) < 100 {
			t.Errorf("%s is nearly empty", name)
		}
		if name != "README.txt" && !strings.Contains(string(files["README.txt"]), name) {
			t.Errorf("the README does not mention %s", name)
		}
	}
	checks, ok := files["11-m365-checks.csv"]
	if !ok || !strings.HasPrefix(string(checks), "check_id,category,severity,status,title,found,remediation") {
		t.Fatalf("the pack has no Microsoft 365 checks: %s", checks)
	}
	snap, err := e.m365.Latest(context.Background())
	if err != nil || len(snap.Findings) == 0 {
		t.Fatalf("no Microsoft 365 findings to look for: %v", err)
	}
	for _, f := range snap.Findings {
		if !strings.Contains(string(checks), f.CheckID) {
			t.Errorf("11-m365-checks.csv has no %s", f.CheckID)
		}
	}
	if !strings.Contains(string(files["04-endpoints.csv"]), "SYD-EXEC-LT04") || !strings.Contains(string(files["02-controls.csv"]), "ISM-1690") || !strings.Contains(string(files["08-audit-log-certificate.md"]), "VALID. All ") || !strings.Contains(string(files["10-cloud-settings.csv"]), "sccspublicforms") {
		t.Error("the pack is missing evidence")
	}
}

func TestM365ChecksCSV(t *testing.T) {
	raw, err := RenderM365ChecksCSV(nil)
	if err != nil || len(raw) < 100 || !strings.Contains(string(raw), "not connected, or has not been read yet") {
		t.Errorf("%v\n%s", err, raw)
	}
	raw, err = RenderM365ChecksCSV(&m365.Snapshot{Coverage: map[string]m365.AreaStatus{m365.AreaDefender: {Status: m365.AreaNoPermission, Detail: "Permission missing."}}})
	if err != nil || len(raw) < 100 {
		t.Errorf("%v\n%s", err, raw)
	}
	for _, area := range m365.AllAreas {
		if !strings.Contains(string(raw), strings.ToUpper(strings.ReplaceAll(area, "_", "-"))) {
			t.Errorf("no row for %s", area)
		}
	}
	if !strings.Contains(string(raw), "no_permission,defender,Permission missing.") || strings.Contains(string(raw), ",ok,") {
		t.Errorf("an area that was not read is shown as read:\n%s", raw)
	}
	raw, err = RenderM365ChecksCSV(&m365.Snapshot{Findings: []m365.M365Finding{{CheckID: "M365-X", Domain: "Entra ID", Severity: "high", Status: "fail", Title: "=HYPERLINK(\"x\")", CurrentValue: "+cmd", Remediation: "@sum"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"'=HYPERLINK", "'+cmd", "'@sum"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %q in:\n%s", want, raw)
		}
	}
}

func coveredAreas(areas ...string) map[string]m365.AreaStatus {
	cov := map[string]m365.AreaStatus{}
	for _, a := range areas {
		cov[a] = m365.AreaStatus{Status: m365.AreaOK}
	}
	return cov
}

func TestDeepM365DetailIsForTheTechnicalReport(t *testing.T) {
	e, _ := reportRig(t)
	yes, no := true, false
	days30 := 30
	limit5 := 5
	lockout10 := 10
	idle60 := 60
	b, _ := render(t, e, everySection)
	b.M365 = &m365.Snapshot{
		Coverage:            coveredAreas(m365.AreaSecureScore, m365.AreaIntune, m365.AreaIntuneSettings, m365.AreaIntuneEnrollment, m365.AreaDefender, m365.AreaDefenderSensors, m365.AreaDefenderAlerts, m365.AreaSecurityIncidents, m365.AreaRiskyUsers, m365.AreaRiskyWorkloads, m365.AreaEntraPolicies, m365.AreaTokenPolicies, m365.AreaIdleTimeout, m365.AreaAuthFlows, m365.AreaGroupSettings, m365.AreaNamedLocations, m365.AreaDomains, m365.AreaSecurityDefaults, m365.AreaConditionalAccess, m365.AreaPIMPolicy, m365.AreaAdminConsent, m365.AreaAppManagement, m365.AreaOAuthGrants, m365.AreaDeviceRegistration, m365.AreaCrossTenant, m365.AreaCrossTenantPartners, m365.AreaAuthMethods, m365.AreaSharePoint),
		SecureScorePct:      73,
		SecureScoreActions:  []m365.SecureScoreAction{{ControlName: "mdo_safelinks", Title: "Turn on Safe Links", Category: "Apps", Service: "MDO", Score: 0, MaxScore: 9, ScorePct: 0, Remediation: "Enable Safe Links."}},
		Intune:              m365.IntuneComplianceSummary{TotalDevices: 10, CompliantCount: 7, NonCompliantCount: 3, EncryptedCount: 6, UnencryptedCount: 2, UnknownEncryptionCount: 2, StaleDevicesCount: 1, UnknownSyncCount: 1},
		IntuneSettings:      m365.IntuneSettingsSummary{SecureByDefault: &yes, ComplianceCheckinThresholdDays: &days30},
		IntuneEnrollment:    m365.IntuneEnrollmentSummary{DefaultPlatformPolicyFound: true, PersonalAllowedPlatforms: []string{}, UnknownPersonalPlatforms: []string{}, AndroidDABlocked: &yes, DefaultDeviceLimit: &limit5},
		Defender:            m365.DefenderSummary{DeviceSecureScore: 61, OnboardedDevices: 12, ImpairedSensors: 2, InactiveSensors: 1, UnknownSensors: 3, ActiveAlerts: 4, UnknownSeverityAlerts: 2},
		SecurityIncidents:   m365.SecurityIncidentsSummary{ActiveHighCount: 2, ActiveMediumCount: 3, UnknownSeverityCount: 1, UnknownStatusCount: 1},
		RiskyUsers:          m365.RiskyUsersSummary{ConfirmedCompromisedCount: 1, HighRiskCount: 2, MediumRiskCount: 3, UnknownRiskCount: 1, UnknownStateCount: 1},
		RiskyWorkloads:      m365.RiskyWorkloadsSummary{ConfirmedCompromisedCount: 1, HighRiskCount: 1, MediumRiskCount: 2, UnknownRiskCount: 1, UnknownStateCount: 1},
		EntraPolicy:         m365.EntraPolicySummary{AllowedToCreateApps: &no, AllowedToCreateTenants: &no, AllowedToCreateSecurityGroups: &no, BlockMsolPowerShell: &yes, AllowedToReadBitlockerKeysForOwnedDevice: &no, AllowEmailVerifiedUsersToJoinOrganization: &no, AllowedToSignUpEmailBasedSubscriptions: &no, PermissionGrantPoliciesKnown: true, GuestUserRoleID: "2af84b1e-32c8-42b7-82bc-daa82404023b", AllowInvitesFrom: "adminsAndGuestInviters"},
		TokenPolicies:       m365.TokenPoliciesSummary{TotalPolicies: 1, LongLivedPolicies: []string{"Long Session (08:00:00)"}, UnknownPolicies: []string{}},
		IdleTimeout:         m365.IdleTimeoutSummary{TotalPolicies: 1, DefaultTimeoutRaw: "01:00:00", DefaultTimeoutMinutes: &idle60, UnknownPolicies: []string{}},
		AuthFlows:           m365.AuthFlowsSummary{SelfServiceSignUpEnabled: &no},
		GroupSettings:       m365.GroupSettingsSummary{GroupUnifiedConfigured: true, EnableGroupCreation: &no, AllowToAddGuests: &no, PasswordRulesConfigured: true, EnableBannedPasswordCheck: &yes, LockoutThreshold: &lockout10},
		NamedLocations:      m365.NamedLocationsSummary{TotalLocationCount: 2, TrustedLocationCount: 1},
		Domains:             m365.DomainPasswordSummary{ManagedVerifiedDomains: 1, ExpiringDomains: []string{}, UnknownExpiryDomains: []string{}},
		SecurityDefaults:    m365.SecurityDefaultsSummary{IsEnabled: &no},
		ConditionalAccess:   m365.ConditionalAccessSummary{EnabledCount: 2},
		PIMPolicy:           m365.PIMRolePolicySummary{PolicyFound: true, ActivationMFARequired: &yes, ActivationApprovalRequired: &yes, ActivationExpirationRequired: &yes, ActivationMaxDuration: "PT8H", ActivationMaxHours: 8, ActiveAdminExpirationRequired: &yes},
		AdminConsent:        m365.AdminConsentSummary{IsEnabled: &yes, ReviewersKnown: true, ReviewerCount: 2},
		AppManagement:       m365.AppManagementSummary{IsEnabled: &yes, RestrictionsKnown: true, PasswordLifetimeCapped: true, MaxPasswordLifetime: "P180D", MaxPasswordLifetimeDays: 180, KeyRestrictionsKnown: true, KeyLifetimeCapped: true, MaxKeyLifetime: "P365D", MaxKeyLifetimeDays: 365},
		OAuthGrants:         m365.OAuthGrantsSummary{TotalAllPrincipalsGrants: 3, RiskyGrants: []m365.RiskyOAuthGrant{}},
		DeviceRegistration:  m365.DeviceRegistrationSummary{MultiFactorAuthConfiguration: "required", LocalAdminPasswordEnabled: &yes},
		CrossTenant:         m365.CrossTenantSummary{IsServiceDefault: &no, B2BInboundUsersAccessType: "blocked", B2BInboundAllUsersTarget: &yes, B2BDirectInboundUsersAccessType: "blocked", B2BDirectInboundAllUsersTarget: &yes, B2BOutboundUsersAccessType: "blocked", B2BOutboundAllUsersTarget: &yes, B2BDirectOutboundUsersAccessType: "blocked", B2BDirectOutboundAllUsersTarget: &yes, InboundTrustMFAAccepted: &no, InboundTrustCompliantDeviceAccepted: &no, InboundTrustHybridDeviceAccepted: &no},
		CrossTenantPartners: m365.CrossTenantPartnersSummary{TotalPartners: 1, InboundTrustPartners: []string{"partner-tid (MFA)"}, AutoConsentPartners: []string{"partner-tid"}},
		AuthMethods:         m365.AuthMethodsSummary{PolicyMigrationState: "migrationComplete", SMSEnabledAllUsers: &yes, VoiceEnabledAllUsers: &no, AuthenticatorState: "enabled", AuthenticatorAppContext: &yes, AuthenticatorLocationContext: &yes},
		SharePoint:          m365.SharePointSummary{SharingCapability: "externalUserAndGuestSharing", ResharingByExternalUsers: &yes, RequireAcceptingUserMatch: &yes, LegacyAuthProtocolsEnabled: &no, IdleSessionSignOutEnabled: &yes, IdleSessionSignOutAfterSeconds: 3600, UnmanagedSyncAppRestricted: &yes},
		Findings: []m365.M365Finding{
			{CheckID: "M365-PASS", Title: "Passing check", Status: "pass", CurrentValue: "Fine.", Remediation: "Nothing."},
			{CheckID: "M365-FAIL", Title: "Failing check", Status: "fail", CurrentValue: "Broken.", Remediation: "Fix it."},
			{CheckID: "M365-UNREAD", Title: "Unread check", Status: "not_assessed", CurrentValue: "Unread.", Remediation: "Sync."},
		},
	}
	b.Audience = "technical"
	page, err := RenderReportHTML(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<td>Intune device health</td><td>10 managed, 6 encrypted, 2 unencrypted, 1 stale (&gt;30 days), 2 encryption not reported, 1 sync time not reported.</td>",
		"<td>Intune compliance settings</td><td>Unassigned devices: marked non-compliant. Validity period: 30 days.</td>",
		"<td>Intune enrolment restrictions</td><td>Personal (BYOD): blocked across Windows, macOS, iOS/iPadOS and Android Enterprise. Legacy Android Device Administrator: blocked. Default limit: 5 devices.</td>",
		"<td>Defender Secure Score for Devices</td><td>61</td>",
		"<td>12 onboarded, 2 impaired, 1 inactive, 3 unknown</td>",
		"<td>4, and 2 more with an unknown severity</td>",
		"<td>Defender XDR active incidents</td><td>2 high or critical, 3 medium, 1 with an unknown severity, 1 with an unknown status</td>",
		"<td>Entra ID risky users</td><td>1 confirmed compromised, 2 high risk, 3 medium risk, 1 with an unknown risk level, 1 with an unknown risk state</td>",
		"<td>Entra ID risky workload identities</td><td>1 confirmed compromised, 1 high risk, 2 medium risk, 1 with an unknown risk level, 1 with an unknown risk state</td>",
		"App registration: users cannot register apps. User consent: disabled. Guest role: restricted guest. Guest invitations: adminsAndGuestInviters. Tenant creation: users cannot create tenants. MSOL PowerShell: blocked. BitLocker recovery keys: blocked. Self-service sign-up: blocked. Security groups: users cannot create security groups. Risky app consent: Not reported.",
		"<td>Token lifetime policies</td><td>1 extended past 1 hour (Long Session (08:00:00))</td>",
		"<td>Web idle session timeout</td><td>01:00:00 (60 min)</td>",
		"<td>External self-service guest sign-up</td><td>disabled</td>",
		"<td>Trusted IP named locations</td><td>tightly scoped (1 trusted IP location)</td>",
		"<td>Domain password expiration</td><td>never expire (1 verified cloud-managed domain)</td>",
		"<td>Microsoft 365 groups and password protection</td><td>Group creation: restricted. External guests in groups: blocked. Custom banned passwords: enabled. Smart Lockout: 10 failed attempts.</td>",
		"<td>Admin consent workflow</td><td>enabled with 2 reviewer scopes</td>",
		"<td>Security Defaults</td><td>disabled (Conditional Access active)</td>",
		"<td>Global Administrator PIM policy</td><td>Activation MFA: required. Approval: required. Max duration: PT8H. Active assignment expiry: required.</td>",
		"<td>App credential policy</td><td>client secrets limited to P180D</td>",
		"<td>App certificate policy</td><td>certificates limited to P365D</td>",
		"<td>Tenant-wide OAuth grants</td><td>no risky non-Microsoft grants (3 tenant-wide grants checked)</td>",
		"<td>Device registration and LAPS</td><td>MFA to join devices: required. Entra LAPS: enabled. Local admin on Entra join: Not reported. Entra join scope: Not reported. Device quota per user: Not reported.</td>",
		"SMS: on for all users. Voice: not on for all users. Unified policy migration: complete. Authenticator context: enabled for all users. FIDO2/passkeys: Not reported. Email OTP: Not reported. Registration campaign: Not reported. System-preferred MFA: Not reported. Temporary Access Pass: Not reported.",
		"<td>Cross-tenant B2B access</td><td>Inbound collaboration: blocked for unlisted external organisations. Inbound direct connect: blocked for unlisted external organisations. Outbound collaboration: blocked for unlisted external organisations. Outbound direct connect: blocked for unlisted external organisations. Inbound trust: not trusted for unlisted external organisations.</td>",
		"<td>Cross-tenant partner overrides</td><td>inbound trust on partner-tid (MFA); auto-consent on partner-tid</td>",
		"External sharing: anonymous links allowed. Guest resharing: allowed. Legacy auth: blocked. Idle sign-out: enabled (1 hour). Unmanaged sync: blocked. Guest invite match: required. Domain restrictions: Not reported.",
		"<h3>Microsoft 365 checks</h3>",
		"<h3>Microsoft Secure Score improvement actions</h3>",
		"Turn on Safe Links",
		`<td class="id">M365-PASS</td><td>Passing check</td><td class="id">Met</td>`,
		`<td class="id">M365-FAIL</td><td>Failing check</td><td class="id">Not met</td>`,
		`<td class="id">M365-UNREAD</td><td>Unread check</td><td class="id">No evidence</td>`,
	} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the technical report has no %q", want)
		}
	}
	if got := intuneHealthSummary(m365.IntuneComplianceSummary{TotalDevices: 5, EncryptedCount: 5, JailbrokenCount: 1, UnknownJailbreakCount: 2}); got != "5 managed, 5 encrypted, 0 unencrypted, 0 stale (>30 days), 1 jailbroken/rooted, 2 jailbreak status not reported." {
		t.Errorf("intuneHealthSummary with jailbreak counts: got %q", got)
	}
	if got := intuneHealthSummary(m365.IntuneComplianceSummary{TotalDevices: 5, EncryptedCount: 5}); strings.Contains(got, "jailbreak") {
		t.Errorf("intuneHealthSummary should omit zero jailbreak counts, got %q", got)
	}

	if got := appCertificateSummary(m365.AppManagementSummary{IsEnabled: &no}); got != "disabled" {
		t.Errorf("appCertificateSummary disabled: got %q", got)
	}
	if got := appCertificateSummary(m365.AppManagementSummary{IsEnabled: &yes}); got != "enabled, certificate restrictions not reported" {
		t.Errorf("appCertificateSummary unknown restrictions: got %q", got)
	}
	if got := appCertificateSummary(m365.AppManagementSummary{IsEnabled: &yes, KeyRestrictionsKnown: true, KeyPolicyUnclear: true}); got != "enabled, unrecognised certificate settings" {
		t.Errorf("appCertificateSummary unclear: got %q", got)
	}
	if got := appCertificateSummary(m365.AppManagementSummary{IsEnabled: &yes, KeyRestrictionsKnown: true}); got != "enabled without certificate restrictions" {
		t.Errorf("appCertificateSummary uncapped: got %q", got)
	}

	// Fields that Microsoft did not return are not reported, and never shown as safe.
	b.M365.EntraPolicy = m365.EntraPolicySummary{}
	b.M365.Domains = m365.DomainPasswordSummary{}
	b.M365.IntuneSettings = m365.IntuneSettingsSummary{}
	b.M365.IntuneEnrollment = m365.IntuneEnrollmentSummary{}
	b.M365.SecurityDefaults = m365.SecurityDefaultsSummary{}
	b.M365.PIMPolicy = m365.PIMRolePolicySummary{}
	b.M365.AdminConsent = m365.AdminConsentSummary{}
	b.M365.AppManagement = m365.AppManagementSummary{}
	b.M365.DeviceRegistration = m365.DeviceRegistrationSummary{}
	b.M365.CrossTenant = m365.CrossTenantSummary{}
	b.M365.AuthMethods = m365.AuthMethodsSummary{}
	b.M365.IdleTimeout = m365.IdleTimeoutSummary{}
	b.M365.SharePoint = m365.SharePointSummary{SharingCapability: "customMode"}
	page, _ = RenderReportHTML(b)
	for _, want := range []string{
		"App registration: Not reported. User consent: Not reported. Guest role: Not reported. Guest invitations: Not reported. Tenant creation: Not reported. MSOL PowerShell: Not reported. BitLocker recovery keys: Not reported. Self-service sign-up: Not reported. Security groups: Not reported. Risky app consent: Not reported.",
		"<td>Intune compliance settings</td><td>Unassigned devices: Not reported. Validity period: Not reported.</td>",
		"<td>Intune enrolment restrictions</td><td>Personal (BYOD): Not reported. Legacy Android Device Administrator: Not reported.</td>",
		"<td>Domain password expiration</td><td>Not reported</td>",
		"<td>Web idle session timeout</td><td>not configured</td>",
		"<td>Admin consent workflow</td><td>Not reported</td>",
		"<td>Security Defaults</td><td>Not reported</td>",
		"<td>Global Administrator PIM policy</td><td>Not reported</td>",
		"<td>App credential policy</td><td>Not reported</td>",
		"<td>App certificate policy</td><td>Not reported</td>",
		"<td>Device registration and LAPS</td><td>MFA to join devices: Not reported. Entra LAPS: Not reported. Local admin on Entra join: Not reported. Entra join scope: Not reported. Device quota per user: Not reported.</td>",
		"<td>Cross-tenant B2B access</td><td>Inbound collaboration: Not reported. Inbound direct connect: Not reported. Outbound collaboration: Not reported. Outbound direct connect: Not reported. Inbound trust: Not reported.</td>",
		"SMS: Not reported. Voice: Not reported. Unified policy migration: Not reported. Authenticator context: Not reported. FIDO2/passkeys: Not reported. Email OTP: Not reported. Registration campaign: Not reported. System-preferred MFA: Not reported. Temporary Access Pass: Not reported.",
		"External sharing: Unrecognised (customMode). Guest resharing: Not reported. Legacy auth: Not reported. Idle sign-out: Not reported. Unmanaged sync: Not reported. Guest invite match: Not reported. Domain restrictions: Not reported.",
	} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the technical report has no %q", want)
		}
	}

	// A scoped cross-tenant rule is reported as scoped rather than missing or tenant-wide.
	b.M365.CrossTenant = m365.CrossTenantSummary{B2BInboundUsersAccessType: "blocked", B2BInboundAllUsersTarget: &no, B2BDirectInboundUsersAccessType: "allowed", B2BDirectInboundAllUsersTarget: &no, B2BOutboundUsersAccessType: "blocked", B2BOutboundAllUsersTarget: &no, B2BDirectOutboundUsersAccessType: "allowed", B2BDirectOutboundAllUsersTarget: &no}
	page, _ = RenderReportHTML(b)
	if !strings.Contains(string(page), "<td>Cross-tenant B2B access</td><td>Inbound collaboration: Scoped (not tenant-wide). Inbound direct connect: Scoped (not tenant-wide). Outbound collaboration: Scoped (not tenant-wide). Outbound direct connect: Scoped (not tenant-wide). Inbound trust: Not reported.</td>") {
		t.Error("the technical report does not describe a scoped cross-tenant rule")
	}

	// What was not read is not checked, never 0 and never fine.
	b.M365.Coverage = coveredAreas()
	page, _ = RenderReportHTML(b)
	for _, row := range []string{"Intune device health", "Intune compliance settings", "Intune enrolment restrictions", "Defender sensors", "Active High and Critical Defender alerts", "Defender XDR active incidents", "Entra ID risky users", "Entra ID risky workload identities", "Entra ID tenant policies", "Token lifetime policies", "Web idle session timeout", "External self-service guest sign-up", "Microsoft 365 groups and password protection", "Trusted IP named locations", "Domain password expiration", "Security Defaults", "Global Administrator PIM policy", "Admin consent workflow", "App credential policy", "App certificate policy", "Tenant-wide OAuth grants", "Device registration and LAPS", "Cross-tenant B2B access", "Cross-tenant partner overrides", "Weak sign-in methods", "SharePoint and OneDrive"} {
		if !strings.Contains(string(page), "<td>"+row+"</td><td>Not checked</td>") {
			t.Errorf("%s should be not checked", row)
		}
	}
	if strings.Contains(string(page), "Defender Secure Score for Devices") {
		t.Error("an unread device secure score was shown")
	}

	// None of it is in the report for the board, which stays short.
	b.M365.Coverage = coveredAreas(m365.AreaSecureScore, m365.AreaIntune, m365.AreaIntuneSettings, m365.AreaIntuneEnrollment, m365.AreaDefender, m365.AreaDefenderSensors, m365.AreaDefenderAlerts, m365.AreaSecurityIncidents, m365.AreaRiskyUsers, m365.AreaRiskyWorkloads, m365.AreaEntraPolicies, m365.AreaTokenPolicies, m365.AreaAuthFlows, m365.AreaGroupSettings, m365.AreaNamedLocations, m365.AreaDomains, m365.AreaSecurityDefaults, m365.AreaConditionalAccess, m365.AreaPIMPolicy, m365.AreaAdminConsent, m365.AreaAppManagement, m365.AreaOAuthGrants, m365.AreaDeviceRegistration, m365.AreaCrossTenant, m365.AreaCrossTenantPartners, m365.AreaAuthMethods, m365.AreaSharePoint)
	b.Audience = "board"
	page, _ = RenderReportHTML(b)
	for _, absent := range []string{"Intune device health", "Intune compliance settings", "Intune enrolment restrictions", "Defender Secure Score for Devices", "Defender sensors", "Defender alerts", "Defender XDR active incidents", "Entra ID risky users", "Entra ID risky workload identities", "Entra ID tenant policies", "Token lifetime policies", "Web idle session timeout", "External self-service guest sign-up", "Microsoft 365 groups and password protection", "Trusted IP named locations", "Domain password expiration", "Security Defaults", "Global Administrator PIM policy", "Admin consent workflow", "App credential policy", "App certificate policy", "Tenant-wide OAuth grants", "Device registration and LAPS", "Cross-tenant B2B access", "Cross-tenant partner overrides", "Weak sign-in methods", "SharePoint and OneDrive", "Microsoft 365 checks", "Microsoft Secure Score improvement actions", "M365-PASS"} {
		if strings.Contains(string(page), absent) {
			t.Errorf("the board report has %q", absent)
		}
	}
	text := regexp.MustCompile(`(?s)<style>.*?</style>|<[^>]+>`).ReplaceAllString(string(page), " ")
	if words := len(strings.Fields(text)); words > 1500 {
		t.Errorf("the board report has %d words", words)
	}
}

func TestEvidenceSaysWhatIsUnknown(t *testing.T) {
	raw, err := renderEndpointsCSV([]store.Device{
		{Hostname: "LNX", OS: "linux", OSName: "Ubuntu 24.04", LastSeenAt: time.Now(), SecurityPosture: protocol.SecurityPosture{FirewallEnabled: true, FailedSections: []string{protocol.SectionEncryption}}},
		{Hostname: "NEW", OS: "windows", OSName: "windows"},
		{Hostname: "SUSE", OS: "linux", OSName: "SLES 12", Unchecked: store.UncheckedNotCovered},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Whether it can be reached from the internet, then its disk, antivirus, firewall and missing updates.
	for _, want := range []string{",false,unknown,unknown,true,0,", ",false,unknown,unknown,unknown,unknown,unknown,0,false,"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %q in:\n%s", want, raw)
		}
	}
}

func TestAnEndpointThatCannotBeCheckedIsNoEvidence(t *testing.T) {
	f := &facts{now: time.Now(), advisories: 5, devices: []device{
		{Hostname: "OK", OS: "linux", LastSeenAt: time.Now()}, {Hostname: "SUSE", OS: "linux", LastSeenAt: time.Now(), Unchecked: store.UncheckedNotCovered}}}
	for name, check := range map[string]func(*facts) assessment{"patched": checkPatched(day, anyFlaw, "software", anyDevice), "seen": checkSeen(anyDevice, day)} {
		if a := check(f); a.Status != StatusNotAssessed || !strings.Contains(a.Evidence, "SUSE") || strings.Contains(a.Evidence, "OK") {
			t.Errorf("%s: %+v", name, a)
		}
	}
	// What was found still counts.
	f.gaps = []gap{{host: "OK", software: "openssl", age: 9 * day}}
	if a := checkPatched(day, anyFlaw, "software", anyDevice)(f); a.Status != StatusFail {
		t.Errorf("%+v", a)
	}
	f.gaps, f.devices[1].Unchecked = nil, ""
	if a := checkPatched(day, anyFlaw, "software", anyDevice)(f); a.Status != StatusPass {
		t.Errorf("%+v", a)
	}
}

// On a new server, nothing found means that there was nothing to look at. A report must not make that sound like good news.
func TestAReportAboutNothingSaysSo(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(st, vuln.NewEngine(st), m365.NewConnector(st, m365.GraphConfig{}), audit.NewLogger(st.DB()))
	for _, audience := range []string{"board", "technical"} {
		_, html := render(t, e, ReportOptions{Audience: audience})
		for _, want := range []string{"No endpoint has enrolled yet, so nothing has been checked", "there was nothing to look at"} {
			if !strings.Contains(html, want) {
				t.Errorf("%s: no %q", audience, want)
			}
		}
		if strings.Contains(html, "0 known vulnerabilities") || strings.Contains(html, "0 endpoints") {
			t.Errorf("%s: it counts what it never looked at", audience)
		}
	}
}
