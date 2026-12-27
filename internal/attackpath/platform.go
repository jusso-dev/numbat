package attackpath

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/jusso-dev/numbat/internal/mitre"
	"github.com/jusso-dev/numbat/internal/store"
)

// These fixes are different on each platform. Auto-Heal only has the Windows ones, and nothing else may carry the name of
// an Auto-Heal fix.

func turnOnFirewall(dev store.Device) RemediationAction {
	act := RemediationAction{
		Title:          fmt.Sprintf("Turn on the firewall on %s", dev.Hostname),
		TargetDeviceID: dev.ID,
		TargetHostname: dev.Hostname,
	}
	if dev.OS == "windows" {
		act.ID, act.Kind, act.AutoHealReady, act.ActionType, act.BenchmarkFixID = "bench-enable_firewall_all", "auto_heal_benchmark", true, "benchmark_fix", "enable_firewall_all"
		act.E8Control, act.Summary = "CIS-WIN11-9.1", "Turns on Windows Firewall for domain, private and public networks."
		return act
	}
	act.ID, act.Kind, act.E8Control = dev.OS+"-enable-firewall-"+slug(dev.Hostname), "os_hardening", "ISM-1416"
	act.Summary = "Use ufw, firewalld or nftables to refuse incoming connections, except the ones the server needs."
	if dev.OS == "darwin" {
		act.Summary = "Turn it on with an Intune endpoint security profile, or in System Settings, under Network."
	}
	act.change = onOne(dev.ID, func(d *store.Device) { d.SecurityPosture.FirewallEnabled = true })
	return act
}

func turnOnAntivirus(dev store.Device) RemediationAction {
	act := RemediationAction{TargetDeviceID: dev.ID, TargetHostname: dev.Hostname}
	if dev.OS == "windows" {
		act.Title = fmt.Sprintf("Turn on Defender real-time protection on %s", dev.Hostname)
		act.ID, act.Kind, act.AutoHealReady, act.ActionType, act.BenchmarkFixID = "bench-enable_defender_realtime", "auto_heal_benchmark", true, "benchmark_fix", "enable_defender_realtime"
		act.E8Control, act.Summary = "CIS-WIN11-18.9.47", "Turns real-time protection back on. Turn on tamper protection in Intune too, so it stays on."
		return act
	}
	act.ID, act.Kind, act.E8Control = dev.OS+"-enable-antivirus-"+slug(dev.Hostname), "os_hardening", "ISM-1417"
	act.Title = fmt.Sprintf("Turn on real-time antivirus protection on %s", dev.Hostname)
	act.Summary = "Microsoft Defender for Endpoint runs on Linux and macOS. Install it, or turn on the antivirus that you use."
	if strings.Contains(strings.ToLower(dev.SecurityPosture.AVProduct), "defender") {
		act.Summary = "Turn it on in your Defender policy, or run \"mdatp config real-time-protection --value enabled\" as an administrator."
	}
	act.change = onOne(dev.ID, func(d *store.Device) {
		p := &d.SecurityPosture
		p.AVEnabled, p.AVRealtimeProtection, p.AVSignaturesUpToDate = true, true, true
	})
	return act
}

// fewerAdmins says how to take administrator rights away.
func fewerAdmins(os string) string {
	switch os {
	case "linux":
		return "Remove the ones that do not need it from the sudo rules, or from the group that gives it to them."
	case "darwin":
		return "Make the ones that do not need it standard users, with your device management or in System Settings."
	}
	return "Remove the ones that do not need it with an Intune account protection policy. Windows LAPS or Endpoint Privilege Management can give access for a short time."
}

// onDevice finds a computer in Microsoft Defender, which knows it by its full name, such as pc-01.corp.example.gov.au.
// https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table
func onDevice(host string) string {
	return fmt.Sprintf("DeviceName =~ %q or DeviceName startswith %q", host, host+".")
}

// failedSettings is a query for what Microsoft Defender says about a setting. Each platform has its own number for one, and
// Microsoft does not publish them, so it looks for the name.
func failedSettings(dev store.Device, words ...string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = fmt.Sprintf("%q", w)
	}
	return fmt.Sprintf("DeviceTvmSecureConfigurationAssessment\n| where %s\n| where IsApplicable and not(IsCompliant)\n| join kind=inner DeviceTvmSecureConfigurationAssessmentKB on ConfigurationId\n| where ConfigurationName has_any (%s)\n| project DeviceName, ConfigurationId, ConfigurationName", onDevice(dev.Hostname), strings.Join(quoted, ", "))
}

// siteName is the name of a website in a log, from the address that was scanned.
func siteName(target string) string {
	if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		return host
	}
	host, _, _ := strings.Cut(target, "/")
	return host
}

// nameTechniques gives every step the name that MITRE gives its number. A tactic stays if one of the techniques is for it,
// and each technique has at least one of its tactics there.
func nameTechniques(paths []DiscoveredPath) {
	for i := range paths {
		p := &paths[i]
		used := slices.Clone(p.MITRETechniques)
		for j := range p.Edges {
			e := &p.Edges[j]
			e.TechniqueName = mitre.Techniques[e.TechniqueID].Name
			used = append(used, e.TechniqueID)
		}
		tactics := slices.DeleteFunc(slices.Clone(p.MITRETactics), func(tactic string) bool {
			return !slices.ContainsFunc(used, func(id string) bool { return slices.Contains(mitre.Techniques[id].Tactics, tactic) })
		})
		for _, id := range p.MITRETechniques {
			of := mitre.Techniques[id].Tactics
			if len(of) > 0 && !slices.ContainsFunc(of, func(tactic string) bool { return slices.Contains(tactics, tactic) }) {
				tactics = append(tactics, of[0])
			}
		}
		p.MITRETactics = tactics
	}
}

// movesBetween says how a stolen administrator account gets from one endpoint to another.
func movesBetween(from, to string) (steal, reuse, spread string) {
	steal, reuse, spread = "T1003", "T1078", "T1021.004"
	if from == "windows" {
		steal = "T1003.001"
	}
	if to == "windows" {
		spread = "T1021.002"
		if from == "windows" {
			reuse = "T1550.002"
		}
	}
	return steal, reuse, spread
}

// withPolicy adds the Windows way to remove an administrator, when there is a Windows endpoint to use it on.
func withPolicy(devices []store.Device) string {
	if slices.ContainsFunc(devices, func(d store.Device) bool { return d.OS == "windows" }) {
		return ", with an Intune account protection policy or your usual tool"
	}
	return ""
}

// isServer reports whether an endpoint is one that nobody reads email or opens documents on.
func isServer(dev store.Device) bool {
	return dev.OS == "linux" || strings.Contains(strings.ToLower(dev.OSName), "server")
}
