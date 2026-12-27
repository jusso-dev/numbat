package osinfo

import (
	"testing"
	"time"
)

func TestReleaseAndSupport(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		host        Host
		key, status string
	}{
		{Host{"windows", "Microsoft Windows 11 Enterprise", "10.0.22631", "22631.4317"}, "os:windows_11_23h2", Ended},
		{Host{"windows", "Microsoft Windows 11 Enterprise", "10.0.26100", "26100.2894"}, "os:windows_11_24h2", Supported},
		{Host{"windows", "Microsoft Windows 11 Pro", "10.0.26100", "26100.2894"}, "os:windows_11_24h2", Ended},
		{Host{"windows", "Microsoft Windows Server 2025 Datacenter", "10.0.26100", "26100.1742"}, "os:windows_server_2025", Supported},
		{Host{"windows", "Microsoft Windows Server 2016 Standard", "10.0.14393", "14393.9784"}, "os:windows_server_2016", Supported},
		{Host{"windows", "Microsoft Windows 10 Enterprise LTSC", "10.0.19044", "19044.1"}, "", Unknown},
		{Host{"windows", "Microsoft Windows 13 Enterprise", "10.0.99999", "99999.1"}, "", Unknown},
		{Host{"darwin", "macOS", "27.3.1", "28D70"}, "os:macos_27", Supported},
		{Host{"darwin", "macOS", "14.8", "23J1"}, "os:macos_14", Ended},
		{Host{"linux", "Ubuntu 24.04.1 LTS", "24.04", "6.8.0"}, "os:ubuntu_24.04", Supported},
		{Host{"linux", "Ubuntu 20.04.6 LTS", "20.04", "5.4.0"}, "os:ubuntu_20.04", Ended},
		{Host{"linux", "Slackware 15", "15", "5.15"}, "", Unknown},
		{Host{"linux", "Amazon Linux 2", "2", "5.10"}, "os:amzn_2", Ended},
		{Host{"linux", "Amazon Linux 2023.9.20251208", "2023", "6.1"}, "os:amzn_2023", Supported},
		{Host{"linux", "Amazon Linux 2027", "2027", "6.18"}, "", Unknown},
		{Host{"linux", "SUSE Linux Enterprise Server 15 SP7", "15.7", "6.4.0"}, "os:sles_15.7", Supported},
		{Host{"linux", "SUSE Linux Enterprise Server for SAP Applications 15 SP7", "15.7", "6.4.0"}, "os:sles_15.7", Supported},
		{Host{"linux", "SUSE Linux Enterprise Server 16.0", "16.0", "6.12.0"}, "os:sles_16.0", Supported},
		{Host{"linux", "openSUSE Leap 16.0", "16.0", "6.12.0"}, "os:leap_16.0", Supported},
		{Host{"linux", "openSUSE Leap 15.6", "15.6", "6.4.0"}, "os:leap_15", Ended},
		{Host{"linux", "openSUSE Tumbleweed", "20261220", "6.19"}, "", Unknown},
		{Host{"linux", "Oracle Linux Server 10.1", "10.1", "6.12.0"}, "os:ol_10", Supported},
		{Host{"linux", "Microsoft Azure Linux 3.0", "3.0", "6.6.157.1"}, "os:azl_3", Supported},
	} {
		if got := Identify(c.host).Key; got != c.key {
			t.Errorf("%s %s: key %q, want %q", c.host.Name, c.host.Build, got, c.key)
		}
		if got := CheckSupport(c.host, now); got.Status != c.status {
			t.Errorf("%s %s: %s, want %s", c.host.Name, c.host.Build, got.Status, c.status)
		}
	}
	// The last day of support is still supported.
	h := Host{"windows", "Microsoft Windows Server 2016 Standard", "10.0.14393", "14393.1"}
	if got := CheckSupport(h, time.Date(2027, 1, 12, 23, 0, 0, 0, time.UTC)); got.Status != Supported {
		t.Errorf("support ended a day early")
	}
}
