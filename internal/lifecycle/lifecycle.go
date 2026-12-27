// Package lifecycle knows when vendors stop fixing flaws in common software. It lives on the server, so new dates do
// not need an agent upgrade, and software is reported as unsupported on the day that it becomes so.
package lifecycle

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

type family struct {
	// name matches what an installer registers. Its first group, if there is one, is the release. Otherwise the release
	// comes from the installed version.
	name *regexp.Regexp
	os   string // limits it to one system
	ends map[string]string
	// all is the date for every version, for a product that no longer exists.
	all         string
	replaceWith string
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)^` + s + `$`) }

// Dates are the last day of free security fixes. They come from each vendor's own lifecycle page, and were checked
// against endoflife.date on 26 December 2026. Paid extensions are not detected.
var families = []family{
	{name: re(`Python (\d+\.\d+)(?:\.\d+)?(?: \(\d\d-bit\))?`), replaceWith: "Python 3.14", ends: map[string]string{
		"2.6": "2013-10-29", "2.7": "2020-01-01", "3.4": "2019-03-18", "3.5": "2020-09-30", "3.6": "2021-12-23", "3.7": "2023-06-27", "3.8": "2024-10-07", "3.9": "2025-10-31",
		"3.10": "2026-10-31", "3.11": "2027-10-31", "3.12": "2028-10-31", "3.13": "2029-10-31", "3.14": "2030-10-31",
	}},
	{name: re(`Node\.js`), replaceWith: "Node.js 24", ends: map[string]string{
		"8": "2019-12-31", "10": "2021-04-30", "12": "2022-04-30", "14": "2023-04-30", "16": "2023-09-11", "17": "2022-06-01", "18": "2025-04-30", "19": "2023-06-01", "20": "2026-04-30",
		"21": "2024-06-01", "22": "2027-04-30", "23": "2025-06-01", "24": "2028-04-30", "25": "2026-06-01", "26": "2029-04-30",
	}},
	{name: re(`Microsoft (?:\.NET (?:Core )?(?:Runtime|SDK|Host)|ASP\.NET Core|Windows Desktop Runtime)\b[^\d]*(\d+\.\d+)\.\d+.*`), replaceWith: ".NET 10", ends: map[string]string{
		"1.0": "2019-06-27", "1.1": "2019-06-27", "2.0": "2018-10-01", "2.1": "2021-08-21", "2.2": "2019-12-23", "3.0": "2020-03-03", "3.1": "2022-12-13", "5.0": "2022-05-10",
		"6.0": "2024-11-12", "7.0": "2024-05-14", "8.0": "2026-11-10", "9.0": "2026-11-10", "10.0": "2028-11-14", "11.0": "2028-11-14",
	}},
	{name: re(`PowerShell (?:\d|Core).*`), os: "windows", replaceWith: "PowerShell 7.6", ends: map[string]string{
		"6.0": "2019-02-13", "6.1": "2019-09-28", "6.2": "2020-09-04", "7.0": "2022-12-03", "7.1": "2022-05-08", "7.2": "2024-11-08", "7.3": "2024-05-08", "7.4": "2026-11-10",
		"7.5": "2026-11-10", "7.6": "2028-11-14",
	}},
	{name: re(`Microsoft SQL Server (\d{4}(?: R2)?)(?: \(64-bit\))?`), replaceWith: "SQL Server 2022", ends: map[string]string{
		"2005": "2016-04-12", "2008": "2019-07-09", "2008 r2": "2019-07-09", "2012": "2022-07-12", "2014": "2024-07-09", "2016": "2026-07-14", "2017": "2027-10-12", "2019": "2030-01-08",
		"2022": "2033-01-11", "2025": "2036-01-06",
	}},
	{name: re(`Microsoft (?:Office|Project|Visio) (?:Professional|Standard|Home|Enterprise|Ultimate|LTSC)[a-z &]* (\d{4})(?: - [a-z-]+)?`), os: "windows", replaceWith: "Microsoft 365 Apps or Office LTSC 2024", ends: map[string]string{
		"2007": "2017-10-10", "2010": "2020-10-13", "2013": "2023-04-11", "2016": "2025-10-14", "2019": "2025-10-14", "2021": "2026-10-13", "2024": "2029-10-09",
	}},
	{name: re(`Microsoft Exchange Server (\d{4})(?: Cumulative Update \d+)?`), replaceWith: "Exchange Server Subscription Edition", ends: map[string]string{
		"2007": "2017-04-11", "2010": "2020-10-13", "2013": "2023-04-11", "2016": "2025-10-14", "2019": "2025-10-14",
	}},
	{name: re(`Microsoft SharePoint Server (\d{4})`), replaceWith: "SharePoint Server Subscription Edition", ends: map[string]string{
		"2010": "2021-04-13", "2013": "2023-04-11", "2016": "2026-07-14", "2019": "2026-07-14",
	}},
	{name: re(`Apache Tomcat.*`), replaceWith: "Tomcat 11", ends: map[string]string{
		"6.0": "2016-12-31", "7.0": "2021-03-31", "8.0": "2018-06-30", "8.5": "2024-03-31", "9.0": "2027-03-31", "10.0": "2022-10-31",
	}},
	{name: re(`PostgreSQL (\d+(?:\.\d+)?).*`), replaceWith: "PostgreSQL 18", ends: map[string]string{
		"9.4": "2020-02-13", "9.5": "2021-02-11", "9.6": "2021-11-11", "10": "2022-11-10", "11": "2023-11-09", "12": "2024-11-21", "13": "2025-11-13", "14": "2026-11-12", "15": "2027-11-11",
		"16": "2028-11-09", "17": "2029-11-08", "18": "2030-11-14",
	}},
	{name: re(`MySQL Server (\d+\.\d+)`), replaceWith: "MySQL 8.4", ends: map[string]string{
		"5.5": "2018-12-31", "5.6": "2021-02-28", "5.7": "2023-10-31", "8.0": "2026-04-30", "8.4": "2032-04-30",
	}},
	{name: re(`OpenSSL (?:Light )?(\d+\.\d+(?:\.\d+)?)[a-z]*\b.*`), replaceWith: "OpenSSL 3.5", ends: map[string]string{
		"1.0.1": "2016-12-31", "1.0.2": "2019-12-31", "1.1.0": "2019-09-11", "1.1.1": "2023-09-11", "3.0": "2026-09-07", "3.1": "2025-03-14", "3.2": "2025-11-23", "3.3": "2026-04-09",
		"3.4": "2026-10-22", "3.5": "2030-04-08", "3.6": "2026-11-01",
	}},
	{name: re(`Adobe (?:Acrobat|Reader|Acrobat Reader) (X|XI|2015|2017|2020)\b.*`), replaceWith: "a current Adobe Acrobat or Acrobat Reader", ends: map[string]string{
		"x": "2015-11-18", "xi": "2017-10-15", "2015": "2020-07-07", "2017": "2022-06-06", "2020": "2025-11-30",
	}},
	{name: re(`(?:Microsoft Teams(?: classic)?|Teams Machine-Wide Installer)`), os: "windows", replaceWith: "the new Microsoft Teams", ends: map[string]string{"1": "2024-07-01"}},
	{name: re(`Java(?:\(TM\))? (6|7)\b.*`), replaceWith: "Java 25", ends: map[string]string{"6": "2018-12-31", "7": "2022-07-31"}},
	// Ubuntu replaces its newer kernels every six months. The dates are of the last security notice for each. The kernel
	// that a release started with is supported for as long as the release.
	{name: re(`linux-image-(?:unsigned-)?(\d+\.\d+)\.0-\d+-(?:generic|lowlatency|azure|aws|gcp|oracle|oem|nvidia)(?:-[a-z0-9]+)?`), os: "linux", replaceWith: "the current Ubuntu kernel", ends: map[string]string{
		"5.17": "2023-07-25", "5.19": "2023-07-27", "6.0": "2023-09-19", "6.1": "2024-03-20", "6.2": "2024-02-14", "6.5": "2024-08-02", "6.11": "2025-07-15", "6.14": "2025-12-15", "6.17": "2026-10-09",
	}},
	{name: re(`Adobe Flash Player.*`), all: "2020-12-31"},
	{name: re(`Adobe Shockwave Player.*`), all: "2019-04-09"},
	{name: re(`Microsoft Silverlight`), all: "2021-10-12"},
}

type installed struct{ os, name, version string }

// known remembers answers, because thousands of endpoints share the same software. A nil answer means that the product
// is not in the list.
var known sync.Map // installed -> *protocol.SupportEnd

// Check returns when support for some installed software ended, or nil if it has not by a given day.
func Check(os, name, version string, now time.Time) *protocol.SupportEnd {
	key := installed{os, name, version}
	v, ok := known.Load(key)
	if !ok {
		v, _ = known.LoadOrStore(key, find(key))
	}
	e := v.(*protocol.SupportEnd)
	// The last day itself is still supported.
	if e == nil || now.UTC().Format(time.DateOnly) <= e.SupportEnded {
		return nil
	}
	return e
}

func find(i installed) *protocol.SupportEnd {
	name := strings.TrimSpace(i.name)
	for n := range families {
		f := &families[n]
		m := f.name.FindStringSubmatch(name)
		if m == nil || (f.os != "" && f.os != i.os) {
			continue
		}
		if f.all != "" {
			return &protocol.SupportEnd{SupportEnded: f.all}
		}
		release := i.version
		if len(m) > 1 {
			release = strings.ToLower(m[1])
		}
		// Vendors count releases in one, two or three parts. The longest one that is listed is the right one.
		for parts := strings.Split(release, "."); len(parts) > 0; parts = parts[:len(parts)-1] {
			if on := f.ends[strings.Join(parts[:min(len(parts), 3)], ".")]; on != "" {
				return &protocol.SupportEnd{SupportEnded: on, ReplaceWith: f.replaceWith}
			}
		}
		return nil
	}
	return nil
}
