package intune

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const token = "nbt_enrol_0123456789abcdef"

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func testPackage() Package {
	return Package{
		ServerURL: "https://numbat.example.gov.au/", EnrolmentToken: token, Ring: "canary", AgentVersion: "1.0.0",
		Checksums: map[string]string{
			WindowsAgent: strings.Repeat("1", 64), MacAgentARM: strings.Repeat("2", 64), MacAgentIntel: strings.Repeat("3", 64),
			LinuxAgentIntel: strings.Repeat("4", 64), LinuxAgentARM: strings.Repeat("5", 64),
		},
	}
}

func scriptsOf(t *testing.T, p Package) map[string]string {
	t.Helper()
	files, err := p.Files()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range files {
		out[f.Filename] = f.Content
	}
	return out
}

func TestAutoHealIsOffUnlessAskedFor(t *testing.T) {
	p := testPackage()
	for name, content := range scriptsOf(t, p) {
		if strings.Contains(content, "--allow-auto-heal") {
			t.Errorf("%s turns on Auto-Heal without being asked", name)
		}
	}
	p.AllowAutoHeal = true
	got := scriptsOf(t, p)
	// On Windows, once to enrol, and once in the task that keeps it running. Auto-Heal has nothing for the others.
	for name, want := range map[string]int{"install-numbat-agent.ps1": 2, "install-macos.sh": 0, "install-linux.sh": 0} {
		if n := strings.Count(got[name], "--allow-auto-heal"); n != want {
			t.Errorf("%s passes --allow-auto-heal %d times, want %d", name, n, want)
		}
	}
	if !strings.Contains(got["install-linux.sh"], "ProtectSystem=strict\nNoNewPrivileges=true") {
		t.Error("an agent that only reports should run with a read-only system")
	}
}

func TestPackageRefusesWhatWouldNotWork(t *testing.T) {
	for name, change := range map[string]func(*Package){
		"no address":       func(p *Package) { p.ServerURL = "" },
		"plain HTTP":       func(p *Package) { p.ServerURL = "http://numbat.example.gov.au" },
		"this machine":     func(p *Package) { p.ServerURL = "https://localhost:8480" },
		"loopback":         func(p *Package) { p.ServerURL = "https://127.0.0.1:8480" },
		"every interface":  func(p *Package) { p.ServerURL = "https://0.0.0.0" },
		"PowerShell quote": func(p *Package) { p.ServerURL = "https://numbat.example.gov.au'; Start-Process calc; #" },
		"shell command":    func(p *Package) { p.ServerURL = "https://numbat.example.gov.au/$(id)" },
		"credentials":      func(p *Package) { p.ServerURL = "https://user:secret@numbat.example.gov.au" },
		"query":            func(p *Package) { p.ServerURL = "https://numbat.example.gov.au/?a=b" },
		"no token":         func(p *Package) { p.EnrolmentToken = "" },
		"token injection":  func(p *Package) { p.EnrolmentToken = "nbt_enrol_abc`whoami`$(id)" },
		"unknown ring":     func(p *Package) { p.Ring = "pilot;id" },
		"no agent":         func(p *Package) { p.Checksums = nil },
		"bad checksum":     func(p *Package) { p.Checksums[WindowsAgent] = "REPLACE_ME" },
	} {
		p := testPackage()
		change(&p)
		if _, err := p.Files(); err == nil {
			t.Errorf("%s was accepted", name)
		}
		if _, err := p.Zip(nil); err == nil {
			t.Errorf("%s was accepted in a ZIP", name)
		}
	}
	sample := testPackage()
	sample.ServerURL, sample.AllowInsecure = "http://127.0.0.1:8480", true
	if _, err := sample.Files(); err != nil {
		t.Errorf("the sample estate should allow a local address: %v", err)
	}
}

func TestZipHoldsEverythingIntuneNeeds(t *testing.T) {
	agent := []byte("the agent")
	raw, err := testPackage().Zip(agent)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[strings.TrimPrefix(f.Name, "numbat-agent/")] = true
	}
	for _, want := range []string{"README.txt", "numbat-agent.exe", "install-numbat-agent.ps1", "detect-numbat-agent.ps1", "uninstall-numbat-agent.ps1", "build-intunewin.ps1", "install-macos.sh", "uninstall-macos.sh", "install-linux.sh", "uninstall-linux.sh", "intune-remediations/detect-smbv1-disabled.ps1"} {
		if !names[want] {
			t.Errorf("the ZIP has no %s", want)
		}
	}
}

func TestScriptsNeverWeakenSecurity(t *testing.T) {
	all := scriptsOf(t, testPackage())
	for _, r := range GenerateProactiveRemediations() {
		all[r.DetectFilename], all[r.RemediateFilename] = r.DetectScript, r.RemediateScript
		if !strings.Contains(r.DetectScript, "exit 0") || !strings.Contains(r.DetectScript, "exit 1") {
			t.Errorf("%s does not give Intune both exit codes", r.DetectFilename)
		}
		if !strings.Contains(r.RemediateScript, "#Requires -RunAsAdministrator") {
			t.Errorf("%s does not ask for administrator rights", r.RemediateFilename)
		}
	}
	for name, content := range all {
		for _, bad := range []string{"Invoke-Expression", "DownloadString", "SkipCertificateCheck", "--insecure", "curl -k", "--enrol-token", "\u2014"} {
			if strings.Contains(content, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

// installRig runs a real install script against a pretend system: its folders are moved into a temporary one, and the
// commands that would change the system are replaced.
type installRig struct {
	dir   string
	agent []byte
}

func newInstallRig(t *testing.T, arch string) installRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	rig := installRig{dir: t.TempDir()}
	log := filepath.Join(rig.dir, "calls.log")
	rig.agent = []byte("#!/bin/bash\n[ \"$1\" = --version ] && echo 'numbat-agent 1.0.0 (test)' && exit 0\necho \"agent $* token=$NUMBAT_ENROL_TOKEN\" >> '" + log + "'\nexit ${AGENT_EXIT:-0}\n")
	for path, content := range map[string]string{
		"served-agent":  string(rig.agent),
		"bin/id":        "#!/bin/bash\necho 0\n",
		"bin/uname":     "#!/bin/bash\necho " + arch + "\n",
		"bin/chown":     "#!/bin/bash\n",
		"bin/sha256sum": "#!/bin/bash\nshasum -a 256 \"$@\"\n",
		"bin/launchctl": "#!/bin/bash\necho \"launchctl $*\" >> '" + log + "'\n",
		"bin/systemctl": "#!/bin/bash\necho \"systemctl $*\" >> '" + log + "'\n",
		"bin/curl":      "#!/bin/bash\necho \"curl $*\" >> '" + log + "'\nwhile [ $# -gt 0 ]; do [ \"$1\" = --output ] && cp '" + rig.dir + "/served-agent' \"$2\"; shift; done\n",
	} {
		full := filepath.Join(rig.dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return rig
}

func (rig installRig) run(t *testing.T, script string, env ...string) (output, calls string, err error) {
	t.Helper()
	root := filepath.Join(rig.dir, "root")
	for _, d := range []string{"Library/LaunchDaemons", "etc/systemd/system", "usr/local/bin"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	moved := regexp.MustCompile(`(["= ])/(Library|var|etc|usr/local)/`).ReplaceAllString(script, "${1}"+root+"/$2/")
	_ = os.Remove(filepath.Join(rig.dir, "calls.log"))
	cmd := exec.Command("/bin/bash", "-c", moved)
	cmd.Env = append([]string{"PATH=" + filepath.Join(rig.dir, "bin") + ":/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR=" + rig.dir}, env...)
	out, err := cmd.CombinedOutput()
	log, _ := os.ReadFile(filepath.Join(rig.dir, "calls.log"))
	return string(out), string(log), err
}

func TestInstallScriptsOnAPretendSystem(t *testing.T) {
	for _, c := range []struct{ script, arch, agent, installed, service string }{
		{"install-macos.sh", "arm64", MacAgentARM, "Library/Numbat/numbat-agent", "launchctl bootstrap system"},
		{"install-macos.sh", "x86_64", MacAgentIntel, "Library/Numbat/numbat-agent", "launchctl bootstrap system"},
		{"install-linux.sh", "aarch64", LinuxAgentARM, "usr/local/bin/numbat-agent", "systemctl restart numbat-agent.service"},
		{"install-linux.sh", "x86_64", LinuxAgentIntel, "usr/local/bin/numbat-agent", "systemctl restart numbat-agent.service"},
	} {
		t.Run(c.script+" on "+c.arch, func(t *testing.T) {
			rig := newInstallRig(t, c.arch)
			installed := filepath.Join(rig.dir, "root", c.installed)
			p := testPackage()

			// An agent that is not the one this server hosts is never installed or run.
			out, calls, err := rig.run(t, scriptsOf(t, p)[c.script])
			if _, statErr := os.Stat(installed); err == nil || statErr == nil || strings.Contains(calls, "agent --server") {
				t.Fatalf("installed an agent with the wrong checksum: %v\n%s\n%s", err, out, calls)
			}
			// Neither is one that has no checksum, and it is not even downloaded.
			delete(p.Checksums, c.agent)
			if out, calls, err := rig.run(t, scriptsOf(t, p)[c.script]); err == nil || calls != "" || !strings.Contains(out, "Nothing was installed") {
				t.Fatalf("carried on without a checksum: %v\n%s\n%s", err, out, calls)
			}

			p.Checksums[c.agent] = sum(rig.agent)
			script := scriptsOf(t, p)[c.script]
			out, calls, err = rig.run(t, script)
			if err != nil || !strings.Contains(out, "installed and enrolled") {
				t.Fatalf("install failed: %v\n%s\n%s", err, out, calls)
			}
			if got, _ := os.ReadFile(installed); !bytes.Equal(got, rig.agent) {
				t.Fatal("the installed agent is not the verified one")
			}
			for _, want := range []string{"https://numbat.example.gov.au/downloads/" + c.agent, "--proto =https", "agent --server https://numbat.example.gov.au --ring canary", "token=" + token, c.service} {
				if !strings.Contains(calls, want) {
					t.Errorf("no %q in:\n%s", want, calls)
				}
			}
			// Again, as an upgrade.
			if out, _, err := rig.run(t, script); err != nil {
				t.Fatalf("running it again failed: %v\n%s", err, out)
			}
			// A failed enrolment is reported, and nothing is left running.
			if out, calls, err := rig.run(t, script, "AGENT_EXIT=1"); err == nil || strings.Contains(out, "installed and enrolled") || strings.Contains(calls, c.service) {
				t.Fatalf("a failed enrolment was reported as success: %v\n%s\n%s", err, out, calls)
			}

			uninstall := strings.Replace(c.script, "install", "uninstall", 1)
			if out, _, err := rig.run(t, scriptsOf(t, p)[uninstall]); err != nil {
				t.Fatalf("%s failed: %v\n%s", uninstall, err, out)
			}
			left := 0
			_ = filepath.WalkDir(filepath.Join(rig.dir, "root"), func(_ string, d os.DirEntry, _ error) error {
				if !d.IsDir() {
					left++
				}
				return nil
			})
			if left != 0 {
				t.Errorf("%s left %d files behind", uninstall, left)
			}
		})
	}
}

func TestWindowsScriptsOnAPretendSystem(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs PowerShell on a system that is not Windows")
	}
	rig := newInstallRig(t, "x86_64")
	stubs := `
# What Windows sets for Intune, which starts these scripts in 32-bit PowerShell. SIXTYFOUR is what everybody else has:
# https://learn.microsoft.com/en-us/windows/win32/winprog64/wow64-implementation-details#environment-variables
$env:ProgramW6432 = '` + rig.dir + `/pf'; ${env:ProgramFiles(x86)} = '` + rig.dir + `/pf86'; $env:ProgramData = '` + rig.dir + `/pd'
$env:ProgramFiles = $(if ($env:SIXTYFOUR) { $env:ProgramW6432 } else { ${env:ProgramFiles(x86)} })
$script:Log = @()
function global:icacls.exe { "icacls $($args[1..9])" | Add-Content '` + rig.dir + `/calls.log'; if ($env:RACE) { 'x' | Set-Content "$($args[0])/planted" }; $global:LASTEXITCODE = 0 }
# Folders belong to whoever OWNER says, until the installer has made its own.
function global:Get-Acl { param($LiteralPath)
  $o = [pscustomobject]@{ sid = $(if ($env:OWNER) { $env:OWNER } else { 'S-1-5-32-544' }) }
  $o | Add-Member ScriptMethod GetOwner { [pscustomobject]@{ Value = $this.sid } } -PassThru }
function global:Invoke-WebRequest { param($Uri, $OutFile, [switch]$UseBasicParsing) Copy-Item '` + rig.dir + `/served-agent' $OutFile; "download $Uri" | Add-Content '` + rig.dir + `/calls.log' }
# Without these, the scripts would stop every real agent on the computer that runs the tests.
function global:Get-Process { param($Name, $ErrorAction) if ($env:RUNNING) { [pscustomobject]@{ Name = $Name; HasExited = $false } } }
function global:Wait-Process { param([Parameter(ValueFromPipeline)]$InputObject, $Timeout) process { } }
function global:Stop-Process { param([Parameter(ValueFromPipeline)]$InputObject, [switch]$Force) process { "stop $($InputObject.Name)" | Add-Content '` + rig.dir + `/calls.log' } }
function global:Get-ScheduledTask { param($TaskName, $ErrorAction) if ($env:HAS_TASK) { $TaskName } }
function global:Disable-ScheduledTask { param($TaskName) "off $TaskName" | Add-Content '` + rig.dir + `/calls.log' }
function global:Enable-ScheduledTask { param($TaskName) "on $TaskName" | Add-Content '` + rig.dir + `/calls.log' }
function global:Unregister-ScheduledTask { param($TaskName, [switch]$Confirm) }
function global:New-ScheduledTaskAction { param($Execute, $Argument) "$Execute $Argument" }
function global:New-ScheduledTaskTrigger { param([switch]$Once, $At, $RepetitionInterval) 'trigger' }
function global:New-ScheduledTaskPrincipal { param($UserId, $LogonType, $RunLevel) $UserId }
function global:New-ScheduledTaskSettingsSet { param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$StartWhenAvailable, $ExecutionTimeLimit) 'settings' }
function global:Register-ScheduledTask { param($TaskName, $Action, $Trigger, $Principal, $Settings, [switch]$Force) "task $TaskName as $Principal runs $Action" | Add-Content '` + rig.dir + `/calls.log' }
`
	run := func(p Package, name string, env ...string) (string, string, error) {
		t.Helper()
		_ = os.Remove(filepath.Join(rig.dir, "calls.log"))
		dir := filepath.Join(rig.dir, "package")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		script := filepath.Join(dir, name)
		if err := os.WriteFile(script, []byte(scriptsOf(t, p)[name]), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", stubs+"\n& '"+script+"'\nexit $LASTEXITCODE")
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		log, _ := os.ReadFile(filepath.Join(rig.dir, "calls.log"))
		return string(out), string(log), err
	}
	installed := filepath.Join(rig.dir, "pf", "Numbat", "numbat-agent.exe")

	p := testPackage()
	out, calls, err := run(p, "install-numbat-agent.ps1")
	if _, statErr := os.Stat(installed); err == nil || statErr == nil || strings.Contains(calls, "agent --server") {
		t.Fatalf("installed an agent with the wrong checksum: %v\n%s\n%s", err, out, calls)
	}
	delete(p.Checksums, WindowsAgent)
	if out, calls, err := run(p, "install-numbat-agent.ps1"); err == nil || calls != "" {
		t.Fatalf("carried on without a checksum: %v\n%s\n%s", err, out, calls)
	}

	p.Checksums[WindowsAgent] = sum(rig.agent)
	misplaced := filepath.Join(rig.dir, "pf86", "Numbat")
	if err := os.MkdirAll(misplaced, 0o755); err != nil {
		t.Fatal(err)
	}
	out, calls, err = run(p, "install-numbat-agent.ps1")
	if err != nil || !strings.Contains(out, "installed and enrolled") {
		t.Fatalf("install failed: %v\n%s\n%s", err, out, calls)
	}
	if _, err := os.Stat(misplaced); err == nil {
		t.Error("the copy that earlier versions left among the 32-bit programs is still there")
	}
	for _, want := range []string{"/downloads/" + WindowsAgent, "agent --server https://numbat.example.gov.au --ring canary", "token=" + token, "task NumbatEndpointAgent as NT AUTHORITY\\SYSTEM", "--once"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in:\n%s", want, calls)
		}
	}
	// Intune asks in 64-bit PowerShell, and has to find what it installed in 32-bit PowerShell.
	if err := os.WriteFile(filepath.Join(rig.dir, "pd", "Numbat", "agent-state.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bits := range []string{"SIXTYFOUR=1", "SIXTYFOUR="} {
		if out, _, err := run(p, "detect-numbat-agent.ps1", bits); err != nil || !strings.Contains(out, "is installed") {
			t.Errorf("%s: Intune would say that the install failed: %v\n%s", bits, err, out)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(rig.dir, "p*", "Numbat", "*.download")); len(left) != 0 {
		t.Errorf("left the download behind: %v", left)
	}
	if out, calls, err := run(p, "install-numbat-agent.ps1", "AGENT_EXIT=1"); err == nil || strings.Contains(calls, "task ") {
		t.Fatalf("a failed enrolment was reported as success: %v\n%s\n%s", err, out, calls)
	}
	// The agent that was there before has to go on reporting, whatever went wrong.
	if out, calls, err := run(p, "install-numbat-agent.ps1", "AGENT_EXIT=1", "HAS_TASK=1"); err == nil || !strings.HasSuffix(strings.TrimSpace(calls), "on NumbatEndpointAgent") {
		t.Fatalf("a failed upgrade left the old agent turned off: %v\n%s\n%s", err, out, calls)
	}
	if out, calls, err := run(p, "install-numbat-agent.ps1", "HAS_TASK=1", "RUNNING=1"); err != nil || !strings.Contains(calls, "off NumbatEndpointAgent") || !strings.Contains(calls, "stop numbat-agent") {
		t.Errorf("an agent that does not finish has to be stopped, or its file cannot be replaced: %v\n%s\n%s", err, out, calls)
	}
	// Any user can make this folder before Numbat does, and would then own what is in it.
	state := filepath.Join(rig.dir, "pd", "Numbat")
	if err := os.WriteFile(filepath.Join(state, "planted"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const somebody = "OWNER=S-1-5-21-1-2-3-1001"
	if out, _, err := run(p, "uninstall-numbat-agent.ps1", somebody); err != nil || !strings.Contains(out, "is still there") {
		t.Fatalf("deleted what somebody else made: %v\n%s", err, out)
	}
	if out, calls, err := run(p, "install-numbat-agent.ps1", somebody); err != nil || !strings.Contains(out, "somebody else made") || !strings.Contains(calls, "icacls /setowner") {
		t.Fatalf("%v\n%s\n%s", err, out, calls)
	}
	if _, err := os.Stat(filepath.Join(state, "planted")); err == nil {
		t.Error("the installer used a folder that somebody else made")
	}
	aside, _ := filepath.Glob(filepath.Join(rig.dir, "pd", "Numbat-not-used-*", "planted"))
	if len(aside) != 1 {
		t.Errorf("their folder is gone: %v", aside)
	}
	// Somebody was quick enough to add a file while the folder was being made.
	if err := os.RemoveAll(state); err != nil {
		t.Fatal(err)
	}
	if out, calls, err := run(p, "install-numbat-agent.ps1", "RACE=1"); err == nil || !strings.Contains(out, "Run this again") || strings.Contains(calls, "agent --server") {
		t.Fatalf("%v\n%s\n%s", err, out, calls)
	}
	if out, _, err := run(p, "install-numbat-agent.ps1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	if out, calls, err := run(p, "uninstall-numbat-agent.ps1", "RUNNING=1"); err != nil || !strings.Contains(calls, "stop numbat-agent") {
		t.Fatalf("uninstall failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Dir(installed)); err == nil {
		t.Error("uninstall left the agent behind")
	}
}

func TestScriptsPassTheirLinters(t *testing.T) {
	files := scriptsOf(t, testPackage())
	for _, r := range GenerateProactiveRemediations() {
		files[r.DetectFilename], files[r.RemediateFilename] = r.DetectScript, r.RemediateScript
	}
	dir := t.TempDir()
	var shell, power []string
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		switch filepath.Ext(name) {
		case ".sh":
			shell = append(shell, path)
		case ".ps1":
			power = append(power, "'"+path+"'")
		}
	}
	if tool, err := exec.LookPath("shellcheck"); err == nil {
		if out, err := exec.Command(tool, shell...).CombinedOutput(); err != nil {
			t.Errorf("shellcheck:\n%s", out)
		}
	}
	if tool, err := exec.LookPath("pwsh"); err == nil {
		check := `$bad = 0; foreach ($f in ` + strings.Join(power, ",") + `) { $e = $null; [void][Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$e); foreach ($x in $e) { "$f $x"; $bad++ } }; exit $bad`
		if out, err := exec.Command(tool, "-NoProfile", "-NonInteractive", "-Command", check).CombinedOutput(); err != nil {
			t.Errorf("PowerShell:\n%s", out)
		}
	}
}
