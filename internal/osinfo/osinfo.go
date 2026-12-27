// Package osinfo works out which release an endpoint runs and whether its vendor still patches it. It
// lives on the server so that new releases and dates do not need an agent upgrade.
package osinfo

import (
	"strconv"
	"strings"
	"time"
)

// Support statuses.
const (
	Supported = "supported"
	Ended     = "ended"
	Unknown   = "unknown"
)

// Release identifies an operating system release. Key matches the product keys used by advisories.
type Release struct {
	Key  string `json:"key,omitempty"`
	Name string `json:"name,omitempty"`
}

// Support says whether the vendor still issues security updates for a release.
type Support struct {
	Status string `json:"status"`
	// EndsOn is the last day of updates, when known.
	EndsOn string `json:"ends_on,omitempty"`
	Note   string `json:"note,omitempty"`
}

type windowsRelease struct {
	build    int
	server   bool
	key      string
	name     string
	business string // Enterprise and Education, or Windows Server extended support
	consumer string // Home and Pro
}

// Dates come from Microsoft's Windows 11 and Windows Server release information pages, checked in
// December 2026. Server dates are the end of extended support.
var windowsReleases = []windowsRelease{
	{9600, true, "os:windows_server_2012_r2", "Windows Server 2012 R2", "2023-10-10", ""},
	{14393, true, "os:windows_server_2016", "Windows Server 2016", "2027-01-12", ""},
	{17763, true, "os:windows_server_2019", "Windows Server 2019", "2029-01-09", ""},
	{20348, true, "os:windows_server_2022", "Windows Server 2022", "2031-10-14", ""},
	{26100, true, "os:windows_server_2025", "Windows Server 2025", "2034-11-14", ""},
	{19045, false, "os:windows_10_22h2", "Windows 10 22H2", "2025-10-14", "2025-10-14"},
	{22000, false, "os:windows_11_21h2", "Windows 11 21H2", "2024-10-08", "2023-10-10"},
	{22621, false, "os:windows_11_22h2", "Windows 11 22H2", "2025-10-14", "2024-10-08"},
	{22631, false, "os:windows_11_23h2", "Windows 11 23H2", "2026-11-10", "2025-11-11"},
	{26100, false, "os:windows_11_24h2", "Windows 11 24H2", "2027-10-12", "2026-10-13"},
	{26200, false, "os:windows_11_25h2", "Windows 11 25H2", "2028-10-10", "2027-10-12"},
	{26300, false, "os:windows_11_26h2", "Windows 11 26H2", "2029-10-09", "2028-10-10"},
}

// Linux dates are the end of free standard updates. Paid extensions are not detected.
//
// Checked in December 2026 against endoflife.date and each vendor. Microsoft has only said the summer of 2027 for Azure
// Linux 3, so it has no date.
var linuxReleases = []struct{ match, key, name, ends string }{
	{"ubuntu 18.04", "os:ubuntu_18.04", "Ubuntu 18.04", "2023-05-31"},
	{"ubuntu 20.04", "os:ubuntu_20.04", "Ubuntu 20.04", "2025-05-31"},
	{"ubuntu 22.04", "os:ubuntu_22.04", "Ubuntu 22.04", "2027-05-31"},
	{"ubuntu 24.04", "os:ubuntu_24.04", "Ubuntu 24.04", "2029-05-31"},
	{"ubuntu 26.04", "os:ubuntu_26.04", "Ubuntu 26.04", "2031-05-29"},
	{"debian gnu/linux 11", "os:debian_11", "Debian 11", "2026-08-31"},
	{"debian gnu/linux 12", "os:debian_12", "Debian 12", "2028-06-30"},
	{"debian gnu/linux 13", "os:debian_13", "Debian 13", "2030-06-30"},
	{"red hat enterprise linux server 7", "os:rhel_7", "RHEL 7", "2024-06-30"},
	{"red hat enterprise linux 8", "os:rhel_8", "RHEL 8", "2029-05-31"},
	{"red hat enterprise linux 9", "os:rhel_9", "RHEL 9", "2032-05-31"},
	{"red hat enterprise linux 10", "os:rhel_10", "RHEL 10", "2035-05-31"},
	{"rocky linux 8", "os:rocky_8", "Rocky Linux 8", "2029-05-31"},
	{"rocky linux 9", "os:rocky_9", "Rocky Linux 9", "2032-05-31"},
	{"rocky linux 10", "os:rocky_10", "Rocky Linux 10", "2035-05-31"},
	{"almalinux 8", "os:alma_8", "AlmaLinux 8", "2029-05-31"},
	{"almalinux 9", "os:alma_9", "AlmaLinux 9", "2032-05-31"},
	{"almalinux 10", "os:alma_10", "AlmaLinux 10", "2035-05-31"},
	{"oracle linux server 7", "os:ol_7", "Oracle Linux 7", "2024-12-31"},
	{"oracle linux server 8", "os:ol_8", "Oracle Linux 8", "2029-07-31"},
	{"oracle linux server 9", "os:ol_9", "Oracle Linux 9", "2032-06-30"},
	{"oracle linux server 10", "os:ol_10", "Oracle Linux 10", "2035-06-30"},
	{"suse linux enterprise server 12", "os:sles_12", "SLES 12", "2024-10-31"},
	{"suse linux enterprise server 15 sp5", "os:sles_15.5", "SLES 15 SP5", "2024-12-31"},
	{"suse linux enterprise server 15 sp6", "os:sles_15.6", "SLES 15 SP6", "2025-12-31"},
	{"suse linux enterprise server 15 sp7", "os:sles_15.7", "SLES 15 SP7", "2031-07-31"},
	{"suse linux enterprise server 16.0", "os:sles_16.0", "SLES 16.0", "2027-11-30"},
	{"suse linux enterprise server 16.1", "os:sles_16.1", "SLES 16.1", "2028-11-30"},
	{"opensuse leap 15", "os:leap_15", "openSUSE Leap 15", "2026-04-30"},
	{"opensuse leap 16.0", "os:leap_16.0", "openSUSE Leap 16.0", "2027-10-31"},
	{"opensuse leap 16.1", "os:leap_16.1", "openSUSE Leap 16.1", "2028-11-30"},
	{"amazon linux 2", "os:amzn_2", "Amazon Linux 2", "2026-06-30"},
	{"amazon linux 2023", "os:amzn_2023", "Amazon Linux 2023", "2029-06-30"},
	{"cbl-mariner/linux", "os:azl_2", "Azure Linux 2", "2025-11-30"},
	{"microsoft azure linux 3", "os:azl_3", "Azure Linux 3", ""},
}

// oldestSupportedMac is the oldest of Apple's three latest releases. Apple does not publish end dates,
// so anything older is treated as unsupported even if it still gets an occasional fix.
const oldestSupportedMac = 15

// Host is what an endpoint reports about its operating system.
type Host struct {
	OS      string // windows, darwin, linux
	Name    string // for example "Microsoft Windows 11 Enterprise"
	Version string
	Build   string // for example "22631.4317"
}

func (h Host) windowsServer() bool { return strings.Contains(strings.ToLower(h.Name), "server") }

func (h Host) windows() *windowsRelease {
	major, _, _ := strings.Cut(h.Build, ".")
	build, err := strconv.Atoi(major)
	if err != nil {
		return nil
	}
	for i := range windowsReleases {
		if r := &windowsReleases[i]; r.build == build && r.server == h.windowsServer() {
			return r
		}
	}
	return nil
}

// linux returns which of linuxReleases a system is, or -1.
func (h Host) linux() int {
	name := strings.ToLower(h.Name)
	// The same system, with SAP's packages.
	name = strings.Replace(name, "suse linux enterprise server for sap applications", "suse linux enterprise server", 1)
	for i, r := range linuxReleases {
		// Amazon Linux 2 is not Amazon Linux 2023.
		if rest, ok := strings.CutPrefix(name, r.match); ok && (rest == "" || rest[0] < '0' || rest[0] > '9') {
			return i
		}
	}
	return -1
}

func (h Host) macMajor() int {
	major, _, _ := strings.Cut(h.Version, ".")
	n, _ := strconv.Atoi(major)
	return n
}

// Identify returns the release, or a zero Release when Numbat does not know it.
func Identify(h Host) Release {
	switch h.OS {
	case "windows":
		if r := h.windows(); r != nil {
			return Release{Key: r.key, Name: r.name}
		}
	case "darwin":
		if n := h.macMajor(); n > 0 {
			return Release{Key: "os:macos_" + strconv.Itoa(n), Name: "macOS " + strconv.Itoa(n)}
		}
	case "linux":
		if i := h.linux(); i >= 0 {
			return Release{Key: linuxReleases[i].key, Name: linuxReleases[i].name}
		}
	}
	return Release{}
}

// CheckSupport reports whether the release still gets security updates on a given day.
func CheckSupport(h Host, now time.Time) Support {
	switch h.OS {
	case "windows":
		r := h.windows()
		if r == nil {
			return Support{Status: Unknown, Note: "Numbat does not recognise Windows build " + h.Build + "."}
		}
		name := strings.ToLower(h.Name)
		if strings.Contains(name, "ltsc") || strings.Contains(name, "ltsb") {
			return Support{Status: Unknown, Note: "Long-Term Servicing Channel editions have their own end dates."}
		}
		ends := r.business
		// Home and Pro stop getting updates a year before Enterprise and Education.
		if !r.server && (strings.Contains(name, " pro") || strings.Contains(name, " home")) {
			ends = r.consumer
		}
		s := byDate(ends, now)
		if s.Status == Ended && r.key == "os:windows_10_22h2" {
			s.Note = "Numbat cannot tell whether this device is covered by paid Extended Security Updates."
		}
		return s
	case "darwin":
		n := h.macMajor()
		if n == 0 {
			break
		}
		if n >= oldestSupportedMac {
			return Support{Status: Supported}
		}
		return Support{Status: Ended, Note: "Only Apple's three latest releases are treated as supported."}
	case "linux":
		if i := h.linux(); i >= 0 && linuxReleases[i].ends == "" {
			return Support{Status: Supported}
		} else if i >= 0 {
			return byDate(linuxReleases[i].ends, now)
		}
	}
	return Support{Status: Unknown, Note: "Numbat does not have an end date for this release."}
}

func byDate(ends string, now time.Time) Support {
	last, err := time.Parse(time.DateOnly, ends)
	if err != nil {
		return Support{Status: Unknown}
	}
	if now.Before(last.AddDate(0, 0, 1)) {
		return Support{Status: Supported, EndsOn: ends}
	}
	return Support{Status: Ended, EndsOn: ends}
}
