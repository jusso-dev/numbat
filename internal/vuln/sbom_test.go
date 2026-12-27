package vuln

import (
	"context"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/store"
)

func TestBuildCycloneDXSBOMAndFleetSoftwareCatalogue(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatalf("seed demo: %v", err)
	}

	eng := NewEngine(st)
	if _, err := eng.LoadBundledFeeds(ctx); err != nil {
		t.Fatalf("load feeds: %v", err)
	}
	if _, err := eng.EvaluateEstate(ctx); err != nil {
		t.Fatalf("evaluate estate: %v", err)
	}

	devices, err := st.ListDevices(ctx, true)
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	findings, err := st.ListVulnFindings(ctx, "", "", "", false)
	if err != nil {
		t.Fatalf("list findings: %v", err)
	}

	bom := BuildCycloneDXSBOM("Southern Cross Civic Services", "Southern Cross Fleet", devices, findings)
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Fatalf("unexpected CycloneDX header: %s %s", bom.BOMFormat, bom.SpecVersion)
	}
	if !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") {
		t.Fatalf("expected urn:uuid serial number, got %s", bom.SerialNumber)
	}
	if len(bom.Components) < 10 {
		t.Fatalf("expected >= 10 SBOM components across OS and apps, got %d", len(bom.Components))
	}
	if len(bom.Vulnerabilities) == 0 {
		t.Fatal("expected matched vulnerabilities linked in CycloneDX 1.5 SBOM")
	}
	foundAffects := false
	for _, v := range bom.Vulnerabilities {
		if len(v.Affects) > 0 {
			foundAffects = true
			break
		}
	}
	if !foundAffects {
		t.Fatal("expected at least one CycloneDX vulnerability linked via affects[].ref")
	}

	catalogue := BuildFleetSoftwareCatalogue(devices, findings)
	if len(catalogue) < 8 {
		t.Fatalf("expected >= 8 aggregated fleet packages, got %d", len(catalogue))
	}
	// EOL software (Adobe Flash Player NPAPI) must bubble to the top for remediation prioritisation.
	if !catalogue[0].EndOfLife {
		t.Fatalf("expected EOL package to sort first, got %+v", catalogue[0])
	}
	foundChrome := false
	for _, entry := range catalogue {
		if entry.Name == "Google Chrome" {
			foundChrome = true
			if entry.DeviceCount < 3 || entry.WingetID != "Google.Chrome" {
				t.Fatalf("unexpected Chrome fleet catalogue rollup: %+v", entry)
			}
		}
	}
	if !foundChrome {
		t.Fatal("expected Google Chrome in fleet software catalogue")
	}
}
