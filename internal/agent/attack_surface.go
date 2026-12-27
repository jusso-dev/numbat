package agent

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// LocalAttackSignal is one thing on this computer that an attacker could use.
type LocalAttackSignal struct {
	ID            string `json:"id"`
	Severity      string `json:"severity"` // critical, high, medium
	Title         string `json:"title"`
	Detail        string `json:"detail"`
	MITRE         string `json:"mitre_technique"`
	ControlRef    string `json:"control_ref"`
	Remediation   string `json:"remediation"`
	AutoHealReady bool   `json:"auto_heal_ready"`
}

// LocalAttackSurfaceReport is what the check found. It is worked out on the computer, and sent nowhere.
type LocalAttackSurfaceReport struct {
	Hostname         string              `json:"hostname"`
	OS               string              `json:"os"`
	OSVersion        string              `json:"os_version"`
	Arch             string              `json:"arch"`
	AgentVersion     string              `json:"agent_version"`
	EvaluatedAt      time.Time           `json:"evaluated_at"`
	OfflineReadOnly  bool                `json:"offline_read_only"`
	CriticalCount    int                 `json:"critical_count"`
	HighCount        int                 `json:"high_count"`
	MediumCount      int                 `json:"medium_count"`
	TotalSignals     int                 `json:"total_signals"`
	ListeningSockets int                 `json:"listening_sockets"`
	InstalledApps    int                 `json:"installed_apps"`
	Signals          []LocalAttackSignal `json:"signals"`
}

var sensitiveExposedPorts = map[int]string{
	22:    "SSH",
	23:    "Telnet",
	135:   "Windows RPC",
	139:   "NetBIOS",
	445:   "SMB",
	1433:  "Microsoft SQL Server",
	3306:  "MySQL / MariaDB",
	3389:  "RDP",
	5432:  "PostgreSQL",
	5985:  "WinRM HTTP",
	5986:  "WinRM HTTPS",
	6379:  "Redis",
	27017: "MongoDB",
}

// EvaluateLocalAttackSurface inspects a collected TelemetrySnapshot offline and flags local attack-path precursors.
func EvaluateLocalAttackSurface(snap *protocol.TelemetrySnapshot) *LocalAttackSurfaceReport {
	now := time.Now().UTC()
	rep := &LocalAttackSurfaceReport{
		AgentVersion:    AgentVersion,
		EvaluatedAt:     now,
		OfflineReadOnly: true,
		Signals:         []LocalAttackSignal{},
	}
	if snap == nil {
		return rep
	}

	rep.Hostname = snap.Hostname
	rep.OS = snap.OS
	rep.OSVersion = snap.OSVersion
	rep.Arch = snap.Arch
	rep.ListeningSockets = len(snap.SecurityPosture.ListeningPorts)
	rep.InstalledApps = len(snap.InstalledSoftware)

	addSignal := func(sig LocalAttackSignal) {
		rep.Signals = append(rep.Signals, sig)
		switch sig.Severity {
		case "critical":
			rep.CriticalCount++
		case "high":
			rep.HighCount++
		default:
			rep.MediumCount++
		}
	}

	posture := snap.SecurityPosture
	hw := snap.Hardware

	// LAS-01: Disk encryption
	if !posture.DiskEncrypted {
		addSignal(LocalAttackSignal{
			ID:            "LAS-01",
			Severity:      "critical",
			Title:         "The disk is not encrypted",
			Detail:        "Anyone who takes the computer can read what is on it, including saved passwords.",
			MITRE:         "T1005",
			ControlRef:    "ISM-0459",
			Remediation:   "Turn on BitLocker, FileVault or LUKS, and keep the recovery key somewhere central, such as Entra ID.",
			AutoHealReady: snap.OS == "windows",
		})
	}

	// LAS-02: Hardware root of trust (Secure Boot / TPM)
	tpmNorm := strings.ToLower(strings.TrimSpace(hw.TPMVersion))
	missingTPM := tpmNorm == "" || tpmNorm == "none" || tpmNorm == "unknown"
	if !hw.SecureBoot || missingTPM {
		reasons := []string{}
		if !hw.SecureBoot {
			reasons = append(reasons, "Secure Boot is off")
		}
		if missingTPM {
			reasons = append(reasons, "no TPM was found")
		}
		addSignal(LocalAttackSignal{
			ID:            "LAS-02",
			Severity:      "high",
			Title:         "It could start with software that was tampered with",
			Detail:        upperFirst(strings.Join(reasons, ", and ")) + ".",
			MITRE:         "T1542.003",
			ControlRef:    "ISM-1745",
			Remediation:   "Turn on Secure Boot and the TPM in the firmware settings.",
			AutoHealReady: false,
		})
	}

	// LAS-03: Antivirus / real-time protection
	if !posture.AVEnabled || !posture.AVRealtimeProtection {
		addSignal(LocalAttackSignal{
			ID:            "LAS-03",
			Severity:      "critical",
			Title:         "Antivirus is not protecting it",
			Detail:        antivirusDetail(posture),
			MITRE:         "T1685",
			ControlRef:    "ISM-1417",
			Remediation:   "Turn on real-time protection, and tamper protection so that it stays on.",
			AutoHealReady: false,
		})
	}

	// LAS-04: Host firewall
	if !posture.FirewallEnabled {
		addSignal(LocalAttackSignal{
			ID:            "LAS-04",
			Severity:      "high",
			Title:         "The firewall is off",
			Detail:        "Any other computer on the network can try every service this one offers.",
			MITRE:         "T1686",
			ControlRef:    "ISM-1416",
			Remediation:   "Turn on the firewall for every network.",
			AutoHealReady: snap.OS == "windows",
		})
	}

	// LAS-05: Exposed sensitive database / admin sockets on all interfaces
	exposedServices := []string{}
	for _, lp := range posture.ListeningPorts {
		if lp.Exposure != "all_interfaces" {
			continue
		}
		if svc, ok := sensitiveExposedPorts[lp.Port]; ok {
			exposedServices = append(exposedServices, fmt.Sprintf("%s (port %d)", svc, lp.Port))
		}
	}
	sort.Strings(exposedServices)
	if len(exposedServices) > 0 {
		addSignal(LocalAttackSignal{
			ID:            "LAS-05",
			Severity:      "critical",
			Title:         "The network can reach its databases or remote access",
			Detail:        strings.Join(exposedServices, ", ") + ".",
			MITRE:         "T1021",
			ControlRef:    "ISM-1416",
			Remediation:   "If nothing else needs one, make it listen only on 127.0.0.1. Otherwise, use the firewall to allow only the computers that do.",
			AutoHealReady: false,
		})
	}

	// LAS-06: Windows SMBv1 enabled
	if snap.OS == "windows" && !posture.SMBv1Disabled {
		addSignal(LocalAttackSignal{
			ID:            "LAS-06",
			Severity:      "critical",
			Title:         "SMBv1 is on",
			Detail:        "It is an old way of sharing files that ransomware uses to spread.",
			MITRE:         "T1210",
			ControlRef:    "ISM-1962",
			Remediation:   "Turn SMBv1 off.",
			AutoHealReady: true,
		})
	}

	// LAS-07: Windows Defender ASR / Office Macro hardening gap
	if snap.OS == "windows" && (posture.ASRRulesCount < 5 || !posture.OfficeMacrosRestricted) {
		addSignal(LocalAttackSignal{
			ID:            "LAS-07",
			Severity:      "high",
			Title:         "Office documents from the internet could run code",
			Detail:        officeDetail(posture),
			MITRE:         "T1566.001",
			ControlRef:    "E8-P3 / E8-P4",
			Remediation:   "Block macros in files from the internet, and turn on the attack surface reduction rules.",
			AutoHealReady: true,
		})
	}

	// LAS-08: Standing local administrator sprawl
	if len(snap.LocalAdmins) > 2 {
		addSignal(LocalAttackSignal{
			ID:            "LAS-08",
			Severity:      "high",
			Title:         fmt.Sprintf("%d accounts or groups are administrators", len(snap.LocalAdmins)),
			Detail:        strings.Join(snap.LocalAdmins, ", ") + ". An attacker who takes over any of them controls this computer.",
			MITRE:         "T1078.003",
			ControlRef:    "E8-P5",
			Remediation:   "Take out the accounts people use every day. On Windows, use LAPS for the one that is left.",
			AutoHealReady: snap.OS == "windows",
		})
	}

	// LAS-09: Critical OS patches pending
	if posture.OSCriticalPending > 0 {
		addSignal(LocalAttackSignal{
			ID:            "LAS-09",
			Severity:      "high",
			Title:         criticalUpdates(posture.OSCriticalPending),
			Detail:        "The Essential Eight allows 48 hours for these on a server that can be reached from the internet.",
			MITRE:         "T1068",
			ControlRef:    "E8-P6",
			Remediation:   "Install the updates.",
			AutoHealReady: false,
		})
	}

	// LAS-10: Windows Defender Controlled Folder Access disabled (Anti-Ransomware Blind Spot)
	if snap.OS == "windows" && !posture.ControlledFolderAccess {
		addSignal(LocalAttackSignal{
			ID:            "LAS-10",
			Severity:      "high",
			Title:         "Controlled folder access is off",
			Detail:        "Any app can change files in Documents, so ransomware can too.",
			MITRE:         "T1486",
			ControlRef:    "E8-P4-CFA",
			Remediation:   "Turn on controlled folder access in Defender. Start in audit mode to see which apps it would stop.",
			AutoHealReady: true,
		})
	}

	rep.TotalSignals = len(rep.Signals)
	return rep
}

// RenderLocalAttackSurfaceText writes the report for a person to read, most serious first.
func RenderLocalAttackSurfaceText(rep *LocalAttackSurfaceReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "What an attacker could use on %s\n", rep.Hostname)
	b.WriteString("This check only reads. Nothing was changed, and nothing was sent.\n\n")
	if len(rep.Signals) == 0 {
		b.WriteString("It found nothing.\n")
		return b.String()
	}
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2}
	signals := slices.Clone(rep.Signals)
	slices.SortStableFunc(signals, func(a, b LocalAttackSignal) int { return rank[a.Severity] - rank[b.Severity] })
	for _, s := range signals {
		fmt.Fprintf(&b, "%s: %s\n", upperFirst(s.Severity), s.Title)
		fmt.Fprintf(&b, "  %s\n", s.Detail)
		auto := ""
		if s.AutoHealReady {
			auto = " Auto-Heal can do this."
		}
		fmt.Fprintf(&b, "  What to do: %s%s\n", s.Remediation, auto)
		fmt.Fprintf(&b, "  Control %s, ATT&CK %s\n\n", s.ControlRef, s.MITRE)
	}
	return b.String()
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func criticalUpdates(n int) string {
	if n == 1 {
		return "1 critical system update is waiting"
	}
	return fmt.Sprintf("%d critical system updates are waiting", n)
}

func antivirusDetail(p protocol.SecurityPosture) string {
	switch {
	case p.AVProduct == "":
		return "None was found."
	case !p.AVEnabled:
		return p.AVProduct + " is installed, but it is off."
	}
	return p.AVProduct + " is on, but it does not watch files as they are opened."
}

func officeDetail(p protocol.SecurityPosture) string {
	macros := "Macros in files from the internet are blocked"
	if !p.OfficeMacrosRestricted {
		macros = "Macros in files from the internet can run"
	}
	return fmt.Sprintf("%s, and %d of Defender's attack surface reduction rules are blocking.", macros, p.ASRRulesCount)
}
