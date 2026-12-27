// Package feeds builds Numbat's vulnerability dataset from public sources. It downloads whole feeds for a
// fixed list of products, so no request ever reveals what a customer has installed.
package feeds

import (
	"regexp"
	"strings"
)

// Product is an application Numbat can match exactly, both in an endpoint's inventory and in the feeds.
type Product struct {
	Key  string
	Name string
	// CPE lists the NVD vendor:product pairs that describe it.
	CPE []string
	// Edition limits NVD entries to one CPE software edition, such as "esr". Without it, entries for a
	// different edition are ignored.
	Edition string
	// MSRC matches the product's name in Microsoft's security updates.
	MSRC *regexp.Regexp
	// Winget lists package IDs. A trailing * matches a prefix.
	Winget []string
	// Installed matches the name an installer registers. Its first group, if any, is the real version, for
	// products whose registered version is an internal build number.
	Installed *regexp.Regexp
	// Versions, if set, are the only installed versions that are really this product.
	Versions *regexp.Regexp
	// Some vendors fix a flaw in each of their branches, with a build of its own. A build that is fixed in one branch can
	// then be higher than one that is not in the next. OwnBuilds is set when the third number of a version is its branch.
	// Second is the first build of the second branch, where there are two: SQL Server has one with only security fixes, and
	// one with all of them.
	OwnBuilds bool
	Second    int
	// Update says how to get an update, where that is not obvious.
	Update string
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

const (
	officeUpdates     = "Office updates itself. If it stays behind, look at its update policy in Intune or Group Policy, or choose File, Account, Update Options in Word."
	exchangeUpdates   = "Install the newest security update for its cumulative update. If there is none, it needs a newer cumulative update first."
	sharePointUpdates = "Install the newest update, then run the SharePoint Products Configuration Wizard on every server in the farm."
	sqlUpdates        = "Install the newest security update for it, on every instance. A server that has had a cumulative update needs the one for those."
)

// Products is checked in order, so narrower entries come before broader ones.
var Products = []Product{
	{Key: "microsoft_edge", Name: "Microsoft Edge", MSRC: re(`^Microsoft Edge \(Chromium-based\)$`), Winget: []string{"Microsoft.Edge"}, Installed: re(`^Microsoft Edge$`)},
	{Key: "vscode", Name: "Visual Studio Code", MSRC: re(`^Visual Studio Code$`), Winget: []string{"Microsoft.VisualStudioCode"}, Installed: re(`^(?:Microsoft )?Visual Studio Code(?: \(User\))?$`)},
	{Key: "dotnet_8", Name: ".NET 8", MSRC: re(`^\.NET 8\.0(?: installed on Windows)?$`), Installed: re(`^Microsoft (?:\.NET|ASP\.NET Core|Windows Desktop)[^-]*- (8\.0\.\d+)`)},
	{Key: "dotnet_9", Name: ".NET 9", MSRC: re(`^\.NET 9\.0(?: installed on Windows)?$`), Installed: re(`^Microsoft (?:\.NET|ASP\.NET Core|Windows Desktop)[^-]*- (9\.0\.\d+)`)},
	{Key: "dotnet_10", Name: ".NET 10", MSRC: re(`^\.NET 10\.0(?: installed on Windows)?$`), Installed: re(`^Microsoft (?:\.NET|ASP\.NET Core|Windows Desktop)[^-]*- (10\.0\.\d+)`)},

	// For Microsoft 365 Apps, Microsoft's security updates only say where to look. See office.go. The version of Office
	// that comes from an installer file, and Office 2019 with a volume licence, have low build numbers of their own.
	{Key: Office365, Name: "Microsoft 365 Apps", Update: officeUpdates, MSRC: re(`^Microsoft 365 Apps for Enterprise for `), OwnBuilds: true, Versions: re(`^16\.0\.(?:1[1-9]|[2-9]\d)\d{3}\.`),
		Installed: re(`^Microsoft (?:365(?: Apps for (?:enterprise|business))?|Office 365 [\w ]+|Office (?:Home|Professional|Standard|Personal)[a-z &]* 20\d\d)(?: - [\w-]+)?$`)},
	{Key: "office_ltsc_2021", Name: "Office LTSC 2021", Update: officeUpdates, MSRC: re(`^Microsoft Office LTSC 2021 for `), Installed: re(`^Microsoft Office LTSC (?:Professional Plus|Standard) 2021(?: - [\w-]+)?$`)},
	{Key: "office_ltsc_2024", Name: "Office LTSC 2024", Update: officeUpdates, MSRC: re(`^Microsoft Office LTSC 2024 for `), Installed: re(`^Microsoft Office LTSC (?:Professional Plus|Standard) 2024(?: - [\w-]+)?$`)},

	// Every app of Office for Mac has the version of the suite, so one of them speaks for all.
	{Key: officeMac, Name: "Office for Mac", MSRC: re(`^Microsoft Office (?:365 for Mac|LTSC for Mac)`), Installed: re(`^Microsoft Word$`)},

	{Key: "exchange_se", Name: "Exchange Server Subscription Edition", Update: exchangeUpdates, MSRC: re(`^Microsoft Exchange Server Subscription Edition`), OwnBuilds: true, Installed: re(`^Microsoft Exchange Server Subscription Edition(?: (?:RTM|CU ?\d+|Cumulative Update \d+))?$`)},
	{Key: "exchange_2019", Name: "Exchange Server 2019", Update: exchangeUpdates, MSRC: re(`^Microsoft Exchange Server 2019`), OwnBuilds: true, Installed: re(`^Microsoft Exchange Server 2019(?: Cumulative Update \d+)?$`)},
	{Key: "exchange_2016", Name: "Exchange Server 2016", Update: exchangeUpdates, MSRC: re(`^Microsoft Exchange Server 2016`), OwnBuilds: true, Installed: re(`^Microsoft Exchange Server 2016(?: Cumulative Update \d+)?$`)},
	{Key: "sharepoint_se", Name: "SharePoint Server Subscription Edition", Update: sharePointUpdates, MSRC: re(`^Microsoft SharePoint Server Subscription Edition$`), Installed: re(`^Microsoft SharePoint Server Subscription Edition`)},
	{Key: "sharepoint_2019", Name: "SharePoint Server 2019", Update: sharePointUpdates, MSRC: re(`^Microsoft SharePoint Server 2019$`), Installed: re(`^Microsoft SharePoint Server 2019\b`)},
	{Key: "sharepoint_2016", Name: "SharePoint Server 2016", Update: sharePointUpdates, MSRC: re(`^Microsoft SharePoint Enterprise Server 2016$`), Installed: re(`^Microsoft SharePoint Server 2016\b`)},
	{Key: "sql_server_2025", Name: "SQL Server 2025", Update: sqlUpdates, MSRC: re(`^Microsoft SQL Server 2025 for x64-based Systems`), Second: 4000, Installed: re(`^Microsoft SQL Server 2025(?: \(64-bit\))?$`)},
	{Key: "sql_server_2022", Name: "SQL Server 2022", Update: sqlUpdates, MSRC: re(`^Microsoft SQL Server 2022 for x64-based Systems`), Second: 4000, Installed: re(`^Microsoft SQL Server 2022(?: \(64-bit\))?$`)},
	{Key: "sql_server_2019", Name: "SQL Server 2019", Update: sqlUpdates, MSRC: re(`^Microsoft SQL Server 2019 for x64-based Systems`), Second: 4000, Installed: re(`^Microsoft SQL Server 2019(?: \(64-bit\))?$`)},
	{Key: "sql_server_2017", Name: "SQL Server 2017", Update: sqlUpdates, MSRC: re(`^Microsoft SQL Server 2017 for x64-based Systems`), Second: 3000, Installed: re(`^Microsoft SQL Server 2017(?: \(64-bit\))?$`)},
	{Key: "sql_server_2016", Name: "SQL Server 2016", Update: sqlUpdates, MSRC: re(`^Microsoft SQL Server 2016 for x64-based Systems Service Pack 3`), Second: 7000, Installed: re(`^Microsoft SQL Server 2016(?: \(64-bit\))?$`)},

	{Key: "google_chrome", Name: "Google Chrome", CPE: []string{"google:chrome"}, Winget: []string{"Google.Chrome", "Google.Chrome.EXE"}, Installed: re(`^Google Chrome$`)},
	{Key: "firefox_esr", Name: "Mozilla Firefox ESR", CPE: []string{"mozilla:firefox", "mozilla:firefox_esr"}, Edition: "esr", Winget: []string{"Mozilla.Firefox.ESR*"}, Installed: re(`^Mozilla Firefox .*\bESR\b`)},
	{Key: "firefox", Name: "Mozilla Firefox", CPE: []string{"mozilla:firefox"}, Winget: []string{"Mozilla.Firefox"}, Installed: re(`^(?:Mozilla )?Firefox(?: \(.*\))?$`)},
	{Key: "thunderbird", Name: "Mozilla Thunderbird", CPE: []string{"mozilla:thunderbird"}, Winget: []string{"Mozilla.Thunderbird"}, Installed: re(`^(?:Mozilla )?Thunderbird(?: \(.*\))?$`)},
	{Key: "acrobat", Name: "Adobe Acrobat and Reader", CPE: []string{"adobe:acrobat_reader_dc", "adobe:acrobat_dc"}, Edition: "continuous", Winget: []string{"Adobe.Acrobat.Reader.*", "Adobe.Acrobat.Pro"}, Installed: re(`^Adobe Acrobat(?: Reader)?(?: DC)?(?: \(64-bit\))?$`)},
	{Key: "foxit_reader", Name: "Foxit PDF Reader", CPE: []string{"foxit:pdf_reader"}, Winget: []string{"Foxit.FoxitReader"}, Installed: re(`^Foxit (?:PDF )?Reader$`)},
	{Key: "libreoffice", Name: "LibreOffice", CPE: []string{"libreoffice:libreoffice"}, Winget: []string{"TheDocumentFoundation.LibreOffice"}, Installed: re(`^LibreOffice(?: [\d.]+)?$`)},

	{Key: "zoom", Name: "Zoom Workplace", CPE: []string{"zoom:workplace_desktop", "zoom:workplace", "zoom:zoom"}, Winget: []string{"Zoom.Zoom"}, Installed: re(`^Zoom(?: Workplace)?(?: \(.*\))?$`)},
	{Key: "teamviewer", Name: "TeamViewer", CPE: []string{"teamviewer:teamviewer", "teamviewer:remote"}, Winget: []string{"TeamViewer.TeamViewer"}, Installed: re(`^TeamViewer(?: \d+)?$`)},
	{Key: "anydesk", Name: "AnyDesk", CPE: []string{"anydesk:anydesk"}, Winget: []string{"AnyDesk.AnyDesk"}, Installed: re(`^AnyDesk$`)},

	{Key: "7zip", Name: "7-Zip", CPE: []string{"7-zip:7-zip"}, Winget: []string{"7zip.7zip"}, Installed: re(`^7-Zip(?: [\d.]+)?(?: \(.*\))?$`)},
	{Key: "winrar", Name: "WinRAR", CPE: []string{"rarlab:winrar"}, Winget: []string{"RARLab.WinRAR"}, Installed: re(`^WinRAR(?: [\d.]+)?(?: \(.*\))?$`)},
	{Key: "vlc", Name: "VLC media player", CPE: []string{"videolan:vlc_media_player"}, Winget: []string{"VideoLAN.VLC"}, Installed: re(`^VLC(?: media player)?$`)},
	{Key: "notepadpp", Name: "Notepad++", CPE: []string{`notepad-plus-plus:notepad\+\+`}, Winget: []string{"Notepad++.Notepad++"}, Installed: re(`^Notepad\+\+(?: \(.*\))?$`)},
	{Key: "gimp", Name: "GIMP", CPE: []string{"gimp:gimp"}, Winget: []string{"GIMP.GIMP*"}, Installed: re(`^GIMP(?: [\d.]+)?$`)},
	{Key: "keepassxc", Name: "KeePassXC", CPE: []string{"keepassxc:keepassxc"}, Winget: []string{"KeePassXCTeam.KeePassXC"}, Installed: re(`^KeePassXC$`)},
	{Key: "keepass", Name: "KeePass", CPE: []string{"keepass:keepass"}, Winget: []string{"DominikReichl.KeePass"}, Installed: re(`^KeePass Password Safe(?: [\d.]+)?$`)},

	{Key: "putty", Name: "PuTTY", CPE: []string{"putty:putty"}, Winget: []string{"PuTTY.PuTTY"}, Installed: re(`^PuTTY(?: release [\d.]+)?(?: \(.*\))?$`)},
	{Key: "winscp", Name: "WinSCP", CPE: []string{"winscp:winscp"}, Winget: []string{"WinSCP.WinSCP"}, Installed: re(`^WinSCP(?: [\d.]+)?$`)},
	{Key: "filezilla", Name: "FileZilla", CPE: []string{"filezilla-project:filezilla_client", "filezilla-project:filezilla"}, Winget: []string{"TimKosse.FileZilla.Client"}, Installed: re(`^FileZilla(?: Client)?(?: [\d.]+)?$`)},
	{Key: "wireshark", Name: "Wireshark", CPE: []string{"wireshark:wireshark"}, Winget: []string{"WiresharkFoundation.Wireshark"}, Installed: re(`^Wireshark(?: [\d.]+)?(?: x64| \(.*\))?$`)},
	{Key: "openssl", Name: "OpenSSL", CPE: []string{"openssl:openssl"}, Winget: []string{"ShiningLight.OpenSSL*", "FireDaemon.OpenSSL"}, Installed: re(`^OpenSSL(?: (\d+\.\d+\.\d+))?.*$`)},
	{Key: "curl", Name: "curl", CPE: []string{"haxx:curl"}, Winget: []string{"cURL.cURL"}, Installed: re(`^cURL$`)},

	{Key: "git", Name: "Git", CPE: []string{"git-scm:git", "git_for_windows_project:git_for_windows"}, Winget: []string{"Git.Git"}, Installed: re(`^Git(?: version [\d.]+)?$`)},
	{Key: "nodejs", Name: "Node.js", CPE: []string{"nodejs:node.js"}, Winget: []string{"OpenJS.NodeJS*"}, Installed: re(`^Node\.js$`)},
	{Key: "python", Name: "Python", CPE: []string{"python:python"}, Winget: []string{"Python.Python.3*"}, Installed: re(`^Python (3\.\d+\.\d+)(?: \(.*\))?$`)},
	{Key: "docker_desktop", Name: "Docker Desktop", CPE: []string{"docker:docker_desktop", "docker:desktop"}, Winget: []string{"Docker.DockerDesktop"}, Installed: re(`^Docker Desktop$`)},

	{Key: "postgresql", Name: "PostgreSQL", CPE: []string{"postgresql:postgresql"}, Winget: []string{"PostgreSQL.PostgreSQL*"}, Installed: re(`^PostgreSQL(?: \d+)?\s*$`)},
	{Key: "tomcat", Name: "Apache Tomcat", CPE: []string{"apache:tomcat"}, Winget: []string{"ApacheFriends.Tomcat*", "Apache.Tomcat*"}, Installed: re(`^Apache Tomcat [\d.]+.*$`)},
	{Key: "apache_httpd", Name: "Apache HTTP Server", CPE: []string{"apache:http_server"}, Installed: re(`^Apache HTTP Server(?: [\d.]+)?$`)},
	{Key: "jenkins", Name: "Jenkins", CPE: []string{"jenkins:jenkins"}, Edition: "lts", Winget: []string{"Jenkins.Jenkins"}, Installed: re(`^Jenkins(?: [\d.]+)?$`)},
	{Key: "langflow", Name: "Langflow", CPE: []string{"langflow:langflow", "langflow-ai:langflow"}, Installed: re(`^Langflow$`)},
	{Key: "vmware_tools", Name: "VMware Tools", CPE: []string{"vmware:tools"}, Installed: re(`^VMware Tools$`)},
	{Key: "vmware_workstation", Name: "VMware Workstation", CPE: []string{"vmware:workstation"}, Winget: []string{"VMware.WorkstationPro"}, Installed: re(`^VMware Workstation(?: Pro)?$`)},
	{Key: "citrix_workspace", Name: "Citrix Workspace", CPE: []string{"citrix:workspace"}, Winget: []string{"Citrix.Workspace"}, Installed: re(`^Citrix Workspace(?: \d+)?$`)},
	{Key: "cisco_secure_client", Name: "Cisco Secure Client", CPE: []string{"cisco:secure_client", "cisco:anyconnect_secure_mobility_client"}, Installed: re(`^Cisco (?:Secure Client|AnyConnect Secure Mobility Client)`)},
	{Key: "veeam_backup", Name: "Veeam Backup & Replication", CPE: []string{"veeam:veeam_backup_\\&_replication", "veeam:backup_and_replication"}, Installed: re(`^Veeam Backup & Replication(?: Server)?$`)},
}

// Identify finds the product for an installed application and the version to compare. ok is false when
// Numbat does not track it.
func Identify(name, version, wingetID string) (p *Product, v string, ok bool) {
	name = strings.TrimSpace(name)
	for i := range Products {
		p := &Products[i]
		m := p.Installed.FindStringSubmatch(name)
		if m == nil && !p.hasWinget(wingetID) || p.Versions != nil && version != "" && !p.Versions.MatchString(version) {
			continue
		}
		if len(m) > 1 && m[1] != "" {
			return p, m[1], true
		}
		return p, version, true
	}
	return nil, "", false
}

func (p *Product) hasWinget(id string) bool {
	if id == "" {
		return false
	}
	for _, w := range p.Winget {
		if prefix, wild := strings.CutSuffix(w, "*"); (wild && len(id) > len(prefix) && strings.EqualFold(id[:len(prefix)], prefix)) || strings.EqualFold(w, id) {
			return true
		}
	}
	return false
}

// ProductByKey looks a product up by its key.
func ProductByKey(key string) *Product {
	for i := range Products {
		if Products[i].Key == key {
			return &Products[i]
		}
	}
	return nil
}
