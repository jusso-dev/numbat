package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// TestScale times the main pages on a large estate. It is slow, so it only runs when asked:
//
//	NUMBAT_SCALE=2000 go test ./internal/api -run TestScale -v
func TestScale(t *testing.T) {
	n := 0
	if _, _ = fmt.Sscan(os.Getenv("NUMBAT_SCALE"), &n); n == 0 {
		t.Skip("set NUMBAT_SCALE to the number of endpoints")
	}
	ctx := t.Context()
	st := must(store.Open(filepath.Join(t.TempDir(), "scale.db")))
	defer st.Close()
	step := func(name string, f func()) {
		t.Helper()
		start := time.Now()
		f()
		t.Logf("%-28s %8s", name, time.Since(start).Round(time.Millisecond))
	}
	ve := vuln.NewEngine(st)
	step("load vulnerability data", func() {
		if err := ve.LoadBuiltIn(ctx); err != nil {
			t.Fatal(err)
		}
	})
	builds := []string{"26100.2894", "26100.7600", "26100.10251", "22631.4460"}
	names := []string{"Microsoft Windows 11 Enterprise", "Microsoft Windows 11 Enterprise", "Microsoft Windows 11 Enterprise", "Microsoft Windows 11 Pro"}
	step(fmt.Sprintf("save %d endpoints", n), func() {
		for i := range n {
			sw := []protocol.SoftwareItem{
				{Name: "Google Chrome", Version: fmt.Sprintf("%d.0.1", 129+i%30), WingetID: "Google.Chrome"}, {Name: "7-Zip 23.01 (x64)", Version: "23.01", WingetID: "7zip.7zip"},
				{Name: "Mozilla Firefox (x64 en-US)", Version: "140.0"}, {Name: "Zoom Workplace (64-bit)", Version: "6.1.0"},
			}
			for j := range 76 {
				sw = append(sw, protocol.SoftwareItem{Name: fmt.Sprintf("Line of Business App %d", j), Version: "1.2.3", Publisher: "Agency"})
			}
			id := fmt.Sprintf("dev-%05d", i)
			d := &store.Device{ID: id, Hostname: fmt.Sprintf("WS-%05d", i), OS: "windows", OSName: names[i%4], OSVersion: builds[i%4], OSBuild: builds[i%4], IPAddress: fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255),
				Criticality: "standard", RolloutRing: protocol.RingPilot, LastSeenAt: time.Now(), Software: sw, LocalAdmins: []string{`BUILTIN\Administrator`, `AGENCY\helpdesk`},
				Hardware:        protocol.HardwareInfo{SecureBoot: true, TPMVersion: "2.0"},
				SecurityPosture: protocol.SecurityPosture{HardeningReported: true, AVEnabled: true, AVRealtimeProtection: true, AVSignaturesUpToDate: true, FirewallEnabled: true, DiskEncrypted: i%10 > 0, OSSupported: true, ASRRulesCount: i % 16, OfficeMacrosRestricted: i%3 > 0}}
			if err := st.UpsertDevice(ctx, d, ""); err != nil {
				t.Fatal(err)
			}
		}
	})
	step("assess every endpoint", func() { must(ve.EvaluateEstate(ctx)) })
	step("assess one endpoint", func() { must(ve.EvaluateDevice(ctx, "dev-00001")) })

	log := audit.NewLogger(st.DB())
	mc := m365.NewConnector(st, m365.GraphConfig{})
	svc := auth.NewService(st, auth.Config{SessionSecret: "s"})
	srv := NewServer(Dependencies{
		Store: st, Audit: log, Auth: svc, Vuln: ve, M365: mc, Compliance: compliance.NewEngine(st, ve, mc, log),
		Heal: heal.NewEngine(st, log, heal.NewPSAClient(st, deliver.New(nil, false)), must(st.EnsureSigningKeyPair(ctx))),
	}).Handler()
	token := must(svc.StartSession(ctx, auth.Principal{ID: "a", Email: "a@example.gov.au", Role: auth.RoleAdmin}, "", ""))
	for _, path := range []string{"/dashboard", "/devices", "/vulns/updates", "/vulns?status=open", "/attack-paths", "/compliance", "/software", "/search?q=WS-00042", "/devices/dev-00001", "/metrics"} {
		r := httptest.NewRequest(http.MethodGet, "/api/v1"+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		start := time.Now()
		srv.ServeHTTP(w, r)
		t.Logf("GET %-24s %8s %8d KiB  %d", path, time.Since(start).Round(time.Millisecond), w.Body.Len()>>10, w.Code)
	}
}
