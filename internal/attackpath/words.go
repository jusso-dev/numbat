package attackpath

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// Attack paths are read by people who decide what to fix, often in a report away from Numbat. Each one is a sentence
// that says what could happen, followed by steps in order. The ATT&CK techniques are kept beside the steps, for
// analysts.

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// andList joins items the way people say them, such as "a, b and c".
func andList(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

// capitalise starts a sentence. It leaves domain names and accounts alone.
func capitalise(s string) string {
	if first, _, _ := strings.Cut(s, " "); strings.ContainsAny(first, ".@\\") {
		return s
	}
	r, size := utf8.DecodeRuneInString(s)
	return string(unicode.ToUpper(r)) + s[size:]
}

func hasOrHave(n int) string {
	if n == 1 {
		return "has"
	}
	return "have"
}

// permanentAdmins leaves out emergency accounts, which are meant to be permanent.
func permanentAdmins(n int) string {
	if n == 0 {
		return "Nobody but the emergency accounts is a Global Administrator all the time"
	}
	return countOf(n, "account that is not for emergencies is a Global Administrator all the time", "accounts that are not for emergencies are Global Administrators all the time")
}

// deviceGap says what Conditional Access does not check about devices.
func deviceGap(s *m365.Snapshot) string {
	if s.ConditionalAccess.CompliantDevicePartly {
		return "Conditional Access requires a compliant device, but only for some people, apps or kinds of device."
	}
	return "Conditional Access does not require a compliant device."
}

func withoutStrongMFA(n int) string {
	return countOf(n, "administrator does not use phishing-resistant MFA", "administrators do not use phishing-resistant MFA")
}

// silence says how long an agent has been quiet.
func silence(hours int) string {
	if hours < 48 {
		return countOf(hours, "hour", "hours")
	}
	return countOf(hours/24, "day", "days")
}

// serviceName is what people call the service on a well-known port.
func serviceName(port int) string {
	switch port {
	case 23:
		return "Telnet"
	case 445:
		return "Windows file sharing"
	case 2375:
		return "Docker"
	case 5900:
		return "VNC remote control"
	case 5985, 5986:
		return "Windows remote management"
	case 6379:
		return "Redis"
	case 9200:
		return "Elasticsearch"
	case 11211:
		return "Memcached"
	case 27017:
		return "MongoDB"
	case 1433:
		return "SQL Server"
	case 3306:
		return "MySQL"
	case 3389:
		return "Remote Desktop"
	case 5432:
		return "PostgreSQL"
	}
	return fmt.Sprintf("Port %d", port)
}

// How risky it is for a service to answer from the internet.
const (
	needsPassword = 1
	noPassword    = 2 // often left with none, so there may be nothing to guess
)

var riskyFromInternet = map[int]int{
	23: needsPassword, 445: needsPassword, 1433: needsPassword, 3306: needsPassword, 3389: needsPassword, 5432: needsPassword, 5900: needsPassword,
	5985: needsPassword, 5986: needsPassword, 2375: noPassword, 6379: noPassword, 9200: noPassword, 11211: noPassword, 27017: noPassword,
}

// listensToAll reports whether a service accepts connections from other machines.
func listensToAll(l protocol.ListeningService) bool {
	addr := strings.TrimPrefix(strings.ToLower(strings.Trim(l.BindAddress, "[]")), "::ffff:")
	return l.Exposure != "loopback" && addr != "::1" && addr != "localhost" && !strings.HasPrefix(addr, "127.")
}

// scanReached reports whether a scan has connected to a port on a device, which proves that something lets it through.
func (in *Input) scanReached(dev *store.Device, port int) bool {
	return in.scanFound(dev, func(f store.ScanFinding) bool { return f.Port == port })
}

func (in *Input) scanFound(dev *store.Device, what func(store.ScanFinding) bool) bool {
	return slices.ContainsFunc(in.Scans, func(run store.ScanRun) bool {
		return slices.ContainsFunc(run.Findings, func(f store.ScanFinding) bool {
			return in.isAt(dev, firstNonEmpty(f.Host, run.Target)) && what(f)
		})
	})
}

// flaws counts vulnerabilities the way that every page does. A finding can stand for others that the same update fixes.
func flaws(findings []store.VulnFinding) int {
	n := 0
	for i := range findings {
		n += 1 + findings[i].AlsoFixed
	}
	return n
}

// riskyServicePorts are services that only the applications using them should reach.
var riskyServicePorts = map[int]string{
	1433:  "Microsoft SQL Server",
	3306:  "MySQL / MariaDB",
	5432:  "PostgreSQL",
	6379:  "Redis",
	27017: "MongoDB",
	9200:  "Elasticsearch",
	2375:  "Docker, without a password",
	11211: "Memcached",
	23:    "Telnet",
}

// letsAnybodyIn reports whether a scan got an answer from a service without a password.
func letsAnybodyIn(f store.ScanFinding) bool {
	open, _ := f.Metadata["no_password"].(bool)
	return open
}

// scanGotIn reports whether a scan got an answer from this service on an endpoint without a password.
func (in *Input) scanGotIn(dev *store.Device, port int) bool {
	return in.scanFound(dev, func(f store.ScanFinding) bool { return f.Port == port && letsAnybodyIn(f) })
}

// worstFirst sorts what a scan found, so that a machine is judged by its worst problem and not by its first port.
func worstFirst(findings []store.ScanFinding) []store.ScanFinding {
	rank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
	out := slices.Clone(findings)
	slices.SortStableFunc(out, func(a, b store.ScanFinding) int { return cmp.Compare(rank[b.Severity], rank[a.Severity]) })
	return out
}

// everywhereByDefault reports whether an account is a local administrator of every endpoint because Windows or Entra ID
// makes it one. Those are groups and roles, not one account whose password opens many endpoints.
func everywhereByDefault(account string) bool {
	account = strings.ToLower(account)
	if i := strings.LastIndexByte(account, '\\'); i >= 0 {
		account = account[i+1:]
	}
	return account == "administrator" || account == "root" || account == "domain admins" || account == "enterprise admins" ||
		strings.HasPrefix(account, "s-1-12-1-") // an Entra ID role or group, which Windows shows by its number
}

// cloudAccounts are what the Linux images of cloud providers call their first account. Many servers have one with the
// same name, and each has its own key.
var cloudAccounts = []string{"azureuser", "ubuntu", "ec2-user", "debian", "rocky", "almalinux", "cloud-user", "centos", "fedora", "opc", "adminuser"}

func getsOrGet(n int) string {
	if n == 1 {
		return "gets"
	}
	return "get"
}

func isOrAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

func updateTool(os string) string {
	switch os {
	case "windows":
		return "Windows Update for Business or Intune"
	case "darwin":
		return "Intune or Software Update"
	}
	return "the system's package manager"
}

func osPatchTitle(dev store.Device) string {
	if dev.InternetFacing {
		return dev.Hostname + " can be reached from the internet, and is missing critical updates"
	}
	return dev.Hostname + " is missing critical updates"
}

// osPatchRisk explains why the missing updates matter on this device. The Essential Eight sets 48 hours for critical
// updates on internet-facing systems at every maturity level, but not for other systems until level three.
func osPatchRisk(dev store.Device) string {
	if dev.InternetFacing {
		return "It can be reached from the internet. The Essential Eight allows 48 hours for critical updates on internet-facing systems."
	}
	return "Someone already inside the network could use the flaws those updates fix to take full control of it."
}

// fixes says which vulnerabilities an update deals with.
func fixes(f store.VulnFinding) string {
	if f.FixedVersion == "UNINSTALL_EOL" || f.UpdateTo == "UNINSTALL_EOL" {
		return "The vendor no longer fixes flaws in it, such as " + f.CVEID + "."
	}
	if f.AlsoFixed > 0 {
		return fmt.Sprintf("Fixes %s and %s.", f.CVEID, countOf(f.AlsoFixed, "other vulnerability", "other vulnerabilities"))
	}
	return "Fixes " + f.CVEID + "."
}

// effect says what making this fix does.
func effect(c ChokePoint) string {
	if c.PathsBroken == 0 {
		return "only works together with other fixes"
	}
	return "breaks " + countOf(c.PathsBroken, "path", "paths")
}

// stealAdminSession is how a phished endpoint becomes a phished tenant. user is who Intune says uses the endpoint.
func stealAdminSession(standing []string, user string) string {
	if user != "" {
		return fmt.Sprintf("They steal the session of %s, who uses it. The Global Administrator role is always on for that account.", user)
	}
	return fmt.Sprintf("If an administrator signs in on it, they steal the session. The Global Administrator role is always on for %s.", andList(firstN(standing, 2)))
}

// OfThem says how many out of a number just mentioned: "3 of them", "all of them", or "it" when there was only one.
func OfThem(n, total int) string {
	switch {
	case total == 1 && n == 1:
		return "it"
	case n == total:
		return "all of them"
	}
	return fmt.Sprintf("%d of them", n)
}
