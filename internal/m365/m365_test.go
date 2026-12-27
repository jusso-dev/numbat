package m365

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestM365DemoSnapshotAndPersistence(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	conn := NewDemoConnector(st)
	snap, err := conn.Sync(ctx)
	if err != nil {
		t.Fatalf("Sync demo failed: %v", err)
	}
	if snap.Mode != "demo_fixture" || snap.Intune.TotalDevices != 6 || len(snap.Findings) < 4 {
		t.Fatalf("unexpected demo snapshot: mode=%s devices=%d findings=%d", snap.Mode, snap.Intune.TotalDevices, len(snap.Findings))
	}

	latest, err := conn.Latest(ctx)
	if err != nil || latest.TenantID != snap.TenantID {
		t.Fatalf("Latest snapshot mismatch: err=%v latest=%+v", err, latest)
	}
}

func TestGraphPagination429RetryDefenderAndIntuneDriftCorrelation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	devicePage1Hits := 0
	var mockSrv *httptest.Server
	mockSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/tenant-page/oauth2/v2.0/token":
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		case r.URL.Path == "/v1.0/organization":
			_, _ = w.Write([]byte(`{"value":[{"displayName":"Paginated Agency","verifiedDomains":[{"name":"paginated.gov.au","isDefault":true}]}]}`))
		case r.URL.Path == "/v1.0/deviceManagement/managedDevices" && r.URL.Query().Get("page") == "":
			devicePage1Hits++
			if devicePage1Hits == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"value":[{"id":"int-1","deviceName":"WIN-ALIGNED","operatingSystem":"Windows","complianceState":"compliant","isEncrypted":true}],"@odata.nextLink":"` + mockSrv.URL + `/v1.0/deviceManagement/managedDevices?page=2"}`))
		case r.URL.Path == "/v1.0/deviceManagement/managedDevices" && r.URL.Query().Get("page") == "2":
			_, _ = w.Write([]byte(`{"value":[{"id":"int-2","deviceName":"WIN-DRIFT","operatingSystem":"Windows","complianceState":"compliant","isEncrypted":true},{"id":"int-3","deviceName":"WIN-NO-AGENT","operatingSystem":"Windows","complianceState":"compliant","isEncrypted":true}]}`))
		case r.URL.Path == "/api/vulnerabilities":
			_, _ = w.Write([]byte(`{"value":[{"id":"CVE-2025-0411","name":"7-Zip","severity":"High","cvssV3":7.0,"exposedMachines":2,"exploitVerified":true,"description":"Upgrade 7-Zip"}]}`))
		case r.URL.Path == "/api/exposureScore":
			_, _ = w.Write([]byte(`{"score":31.5}`))
		default:
			_, _ = w.Write([]byte(`{"value":[]}`))
		}
	}))
	defer mockSrv.Close()

	conn := NewConnector(st, GraphConfig{
		TenantID:        "tenant-page",
		ClientID:        "cid",
		ClientSecret:    "sec",
		AuthorityURL:    mockSrv.URL,
		GraphBaseURL:    mockSrv.URL,
		DefenderBaseURL: mockSrv.URL,
	})
	snap, err := conn.Sync(ctx)
	if err != nil {
		t.Fatalf("paginated Sync failed: %v", err)
	}
	if snap.Intune.TotalDevices != 3 || devicePage1Hits != 2 {
		t.Fatalf("expected 3 paginated Intune devices after 429 retry, got total=%d hits=%d", snap.Intune.TotalDevices, devicePage1Hits)
	}
	if len(snap.Defender.Vulnerabilities) != 1 || snap.Defender.Vulnerabilities[0].CVEID != "CVE-2025-0411" {
		t.Fatalf("expected live Defender vulnerability sync, got %+v", snap.Defender.Vulnerabilities)
	}

	// Correlate Intune against agent devices: WIN-ALIGNED ok, WIN-DRIFT unencrypted locally, WIN-NO-AGENT missing, LNX-SRV not in Intune.
	agentDevices := []store.Device{
		{ID: "d1", Hostname: "WIN-ALIGNED", OSName: "Windows 11", IntuneDeviceID: "int-1", SecurityPosture: protocol.SecurityPosture{DiskEncrypted: true}},
		{ID: "d2", Hostname: "WIN-DRIFT", OSName: "Windows 11", IntuneDeviceID: "int-2", SecurityPosture: protocol.SecurityPosture{DiskEncrypted: false}},
		{ID: "d3", Hostname: "LNX-SRV", OSName: "Ubuntu 24.04", SecurityPosture: protocol.SecurityPosture{DiskEncrypted: true}},
	}
	corr := CorrelateIntuneWithAgents(snap, agentDevices)
	byName := map[string]string{}
	for _, c := range corr {
		byName[c.DeviceName] = c.CorrelationStatus
	}
	if byName["WIN-ALIGNED"] != "aligned" || byName["WIN-DRIFT"] != "encryption_drift" || byName["WIN-NO-AGENT"] != "missing_agent" || byName["LNX-SRV"] != "unmanaged_in_intune" {
		t.Fatalf("unexpected Intune-Agent correlation statuses: %+v", byName)
	}

	sampleFindings := []store.VulnFinding{
		{DeviceID: "d1", CVEID: "CVE-2025-0411", SoftwareName: "7-Zip", CVSSScore: 7.0, RealRiskScore: 84, RiskTier: "high", WingetID: "7zip.7zip", Status: "open"},
		{DeviceID: "d2", CVEID: "CVE-2025-3248", SoftwareName: "Langflow", CVSSScore: 9.8, RealRiskScore: 98, RiskTier: "extreme", Status: "open"},
	}
	defCorr := CorrelateDefenderWithNumbat(snap, sampleFindings)
	seenStatus := map[string]bool{}
	for _, item := range defCorr {
		seenStatus[item.CorrelationStatus] = true
	}
	if !seenStatus["confirmed_both"] || !seenStatus["numbat_only"] {
		t.Fatalf("expected both confirmed_both and numbat_only Defender correlations, got %+v", defCorr)
	}

	csvBytes, err := RenderDefenderCorrelationCSV(append(defCorr, DefenderCorrelationItem{
		CVEID:             "=CVE-2025-9999",
		Product:           "+MaliciousFormula",
		Severity:          "critical",
		CVSS:              9.8,
		CorrelationStatus: "numbat_only",
		ActionSummary:     "@check",
	}))
	if err != nil {
		t.Fatalf("RenderDefenderCorrelationCSV failed: %v", err)
	}
	csvText := string(csvBytes)
	for _, want := range []string{
		"CVE ID,Product,Severity,CVSS,Found By,Endpoints In Defender,Endpoints In Numbat,Numbat Risk Score,Auto-Heal Can Fix It,What To Do",
		"'=CVE-2025-9999",
		"'+MaliciousFormula",
		"'@check",
	} {
		if !strings.Contains(csvText, want) {
			t.Fatalf("expected Defender correlation CSV to contain %q, got:\n%s", want, csvText)
		}
	}
	if strings.Contains(csvText, "\u2014") {
		t.Fatal("Defender correlation CSV must not contain em dashes")
	}
}
