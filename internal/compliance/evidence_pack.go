package compliance

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const evidenceFolder = "numbat-evidence-pack/"

const evidenceReadme = `Evidence pack
%s
Made on %s by %s

01-report.html              The full report. Start here
02-controls.csv             Every control Numbat checks, with its result and evidence
03-vulnerabilities.csv      Every known vulnerability on every endpoint
04-endpoints.csv            Every endpoint and its security settings. "unknown" means that its agent could not read one
05-attack-paths.md          How an attacker could reach something important, and what stops it
06-everything.json          All of the above in one file, for tools
07-audit-log.csv            Numbat's own audit log
08-audit-log-certificate.md What checking the audit log found
09-asd-essentials.csv       Every action in ASD Essentials, in every domain, with its rating and the reason
10-cloud-settings.csv       Every setting that was checked in Azure, Azure DevOps, Jira and Confluence
11-m365-checks.csv        Every Microsoft 365, Entra ID and Defender check, with its result and what to do
MANIFEST.sha256             The checksum of each file

To check that no file has been changed, run this in the folder:

    shasum -a 256 -c MANIFEST.sha256

On Windows, run this in PowerShell. It says True for each file that is as it was:

    Get-Content MANIFEST.sha256 | ForEach-Object { $sum, $file = $_ -split '  ', 2; "$((Get-FileHash $file).Hash -eq $sum)  $file" }

To check the whole pack, choose the ZIP on the Reports page in Numbat. It compares the file with its audit log.
`

// BuildEvidencePack makes a ZIP with everything an auditor needs, and a checksum for each file.
func (e *Engine) BuildEvidencePack(ctx context.Context, generatedBy string, opts ReportOptions) ([]byte, error) {
	bundle, err := e.BuildReport(ctx, generatedBy, opts)
	if err != nil {
		return nil, err
	}
	analysis, err := e.EvaluateAttackPaths(ctx)
	if err != nil {
		return nil, err
	}
	verified, err := e.audit.VerifyChain(ctx)
	if err != nil {
		return nil, err
	}
	summary, err := e.audit.Summarise(ctx, audit.Filter{})
	if err != nil {
		return nil, err
	}
	var auditCSV bytes.Buffer
	if err := e.audit.Export(ctx, &auditCSV, "csv", audit.Filter{}); err != nil {
		return nil, err
	}
	report, err1 := RenderReportHTML(bundle)
	controls, _, err2 := RenderFrameworkCSV(bundle.Compliance, "", "")
	findings, err3 := vuln.RenderVulnsCSV(bundle.Vulnerabilities)
	endpoints, err4 := renderEndpointsCSV(bundle.Devices)
	everything, err5 := json.MarshalIndent(bundle, "", "  ")
	view, err6 := e.Essentials(ctx, bundle.Compliance)
	if err6 != nil {
		return nil, err6
	}
	ratings, err7 := RenderEssentialsCSV(view, bundle.OrganisationName)
	services, err8 := e.cloud.Connected(ctx)
	settings, err9 := RenderCloudCSV(services)
	m365Checks, err10 := renderM365ChecksCSV(bundle.M365)
	for _, err := range []error{err1, err2, err3, err4, err5, err7, err8, err9, err10} {
		if err != nil {
			return nil, err
		}
	}

	files := []struct {
		name string
		data []byte
	}{
		{"README.txt", fmt.Appendf(nil, evidenceReadme, bundle.OrganisationName, when.Time(bundle.GeneratedAt), generatedBy)},
		{"01-report.html", report},
		{"02-controls.csv", controls},
		{"03-vulnerabilities.csv", findings},
		{"04-endpoints.csv", endpoints},
		{"05-attack-paths.md", []byte(attackpath.RenderMarkdownBrief(bundle.OrganisationName, analysis))},
		{"06-everything.json", everything},
		{"07-audit-log.csv", auditCSV.Bytes()},
		{"08-audit-log-certificate.md", audit.RenderIntegrityCertificate(bundle.OrganisationName, verified, summary)},
		{"09-asd-essentials.csv", ratings},
		{"10-cloud-settings.csv", settings},
		{"11-m365-checks.csv", m365Checks},
	}

	var manifest strings.Builder
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	add := func(name string, data []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: evidenceFolder + name, Method: zip.Deflate, Modified: bundle.GeneratedAt})
		if err == nil {
			_, err = w.Write(data)
		}
		return err
	}
	for _, f := range files {
		fmt.Fprintf(&manifest, "%x  %s\n", sha256.Sum256(f.data), f.name)
		if err := add(f.name, f.data); err != nil {
			return nil, err
		}
	}
	if err := add("MANIFEST.sha256", []byte(manifest.String())); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// renderM365ChecksCSV lists each Microsoft 365 check. With no findings it lists what each area could read, so that
// a missing snapshot or an unread area is never mistaken for a clean result.
func renderM365ChecksCSV(snap *m365.Snapshot) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"check_id", "category", "severity", "status", "title", "found", "remediation"})
	switch {
	case snap == nil:
		_ = w.Write([]string{"M365-NOT-READ", "Microsoft 365", "", "not_assessed", "Microsoft 365 checks", "Microsoft 365 is not connected, or has not been read yet, so nothing was checked.", "Connect Microsoft 365 and read it again."})
	case len(snap.Findings) == 0:
		for _, area := range m365.AllAreas {
			c := snap.Coverage[area]
			status := c.Status
			if status == "" {
				status = "not_assessed"
			}
			found := c.Detail
			if found == "" {
				found = "No checks were recorded for this area."
			}
			_ = w.Write([]string{"M365-COVERAGE-" + strings.ToUpper(strings.ReplaceAll(area, "_", "-")), "Coverage", "", sanitizeComplianceCSV(status), sanitizeComplianceCSV(strings.ReplaceAll(area, "_", " ")), sanitizeComplianceCSV(found), ""})
		}
	default:
		for _, f := range snap.Findings {
			_ = w.Write([]string{sanitizeComplianceCSV(f.CheckID), sanitizeComplianceCSV(f.Domain), sanitizeComplianceCSV(f.Severity), sanitizeComplianceCSV(f.Status), sanitizeComplianceCSV(f.Title), sanitizeComplianceCSV(f.CurrentValue), sanitizeComplianceCSV(f.Remediation)})
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func renderEndpointsCSV(devices []store.Device) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"endpoint", "system", "version", "build", "last_reported", "internet_facing", "disk_encrypted", "real_time_protection", "firewall", "critical_updates_missing", "local_administrators", "vulnerabilities", "system_checked_for_vulnerabilities", "ring", "auto_heal", "tags"})
	for _, d := range devices {
		p := d.SecurityPosture
		// What an agent could not read is not evidence for either answer.
		known := func(section, value string) string {
			if !d.Knows(section) {
				return "unknown"
			}
			return value
		}
		_ = w.Write([]string{
			sanitizeComplianceCSV(d.Hostname), sanitizeComplianceCSV(d.OSName), sanitizeComplianceCSV(d.OSVersion), sanitizeComplianceCSV(d.OSBuild), d.LastSeenAt.UTC().Format(time.RFC3339),
			strconv.FormatBool(d.InternetFacing), known(protocol.SectionEncryption, strconv.FormatBool(p.DiskEncrypted)),
			known(protocol.SectionAntivirus, strconv.FormatBool(p.AVRealtimeProtection)), known(protocol.SectionFirewall, strconv.FormatBool(p.FirewallEnabled)),
			known(protocol.SectionUpdates, strconv.Itoa(p.OSCriticalPending)), known(protocol.SectionAdmins, sanitizeComplianceCSV(strings.Join(d.LocalAdmins, "; "))), strconv.Itoa(d.OpenVulnCount), strconv.FormatBool(d.Unchecked == "" && d.HasReported()), string(d.RolloutRing),
			strconv.FormatBool(d.AutoHealOptIn && d.AutoHealPermitted), sanitizeComplianceCSV(strings.Join(d.Tags, "; ")),
		})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}
