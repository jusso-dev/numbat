package api

import (
	"cmp"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// linuxImages are current and old images of each distribution. Old ones have plenty to find. Current ones have little, so
// anything reported there that the distribution does not offer is a false alarm.
var linuxImages = []string{
	"ubuntu:22.04", "ubuntu:24.04", "ubuntu:26.04", "ubuntu:jammy-20230624", "ubuntu:noble-20240423", "debian:12", "debian:13", "debian:bookworm-20240311",
	"rockylinux/rockylinux:8", "rockylinux/rockylinux:9", "rockylinux/rockylinux:10", "rockylinux/rockylinux:9.3", "almalinux:8", "almalinux:9", "almalinux:10", "almalinux:9.3",
	"redhat/ubi8", "redhat/ubi9", "redhat/ubi10", "redhat/ubi9:9.3",
	"registry.suse.com/bci/bci-base:15.7", "registry.suse.com/bci/bci-base:15.7-5.5.2", "registry.suse.com/bci/bci-base:16.0", "registry.suse.com/bci/bci-base:16.0-6.20", "opensuse/leap:16.0",
	"amazonlinux:2023", "amazonlinux:2023.6.20241212.0", "oraclelinux:8", "oraclelinux:8.9", "oraclelinux:9", "oraclelinux:10", "mcr.microsoft.com/azurelinux/base/core:3.0", "mcr.microsoft.com/azurelinux/base/core:3.0.20251021",
}

// TestLinuxImages runs the real agent in each image, and compares what Numbat says is missing with what apt or dnf says.
// It needs a local Docker and the internet, so it only runs when asked, with the name of the Docker context to use:
//
//	NUMBAT_LINUX_IMAGES=colima go test ./internal/api -run TestLinuxImages -v -timeout 20m
//
// The data for Ubuntu, Debian, Amazon Linux and Oracle Linux does not come with the server. Make a file with numbat-feeds,
// and give its path in NUMBAT_DATASET, to include those.
func TestLinuxImages(t *testing.T) {
	where := os.Getenv("NUMBAT_LINUX_IMAGES")
	if where == "" {
		t.Skip("set NUMBAT_LINUX_IMAGES to the name of a local Docker context")
	}
	docker := func(args ...string) (string, error) {
		out, err := exec.CommandContext(t.Context(), "docker", append([]string{"--context", where}, args...)...).Output()
		return strings.TrimSpace(string(out)), err
	}
	bin := linuxAgent(t, must(docker("version", "--format", "{{.Server.Arch}}")))
	compareEach(t, linuxImages, func(t *testing.T, image string) linuxShell {
		box, err := docker("create", "--label", "numbat-test", image, "sleep", "900")
		if err != nil {
			t.Fatalf("create: %v", err)
		}
		t.Cleanup(func() { _ = exec.Command("docker", "--context", where, "rm", "-f", box).Run() })
		for _, step := range [][]string{{"cp", bin, box + ":/usr/local/bin/numbat-agent"}, {"start", box}} {
			if _, err := docker(step...); err != nil {
				t.Fatalf("%s: %v", step[0], err)
			}
		}
		return func(command string) (string, error) { return docker("exec", box, "sh", "-c", command) }
	})
}

// TestLinuxMachines does the same on virtual machines, which run a kernel of their own. It takes the names of Lima
// machines that are already running, and puts the agent in /usr/local/bin on each:
//
//	NUMBAT_LINUX_MACHINES="ubuntu rocky" go test ./internal/api -run TestLinuxMachines -v
func TestLinuxMachines(t *testing.T) {
	names := strings.Fields(os.Getenv("NUMBAT_LINUX_MACHINES"))
	if len(names) == 0 {
		t.Skip("set NUMBAT_LINUX_MACHINES to the names of running Lima machines")
	}
	bin := linuxAgent(t, runtime.GOARCH)
	compareEach(t, names, func(t *testing.T, name string) linuxShell {
		copied := exec.CommandContext(t.Context(), "limactl", "shell", "--workdir", "/", name, "sudo", "sh", "-c", "cat > /tmp/numbat-agent && install -m 755 /tmp/numbat-agent /usr/local/bin/numbat-agent")
		copied.Stdin = must(os.Open(bin))
		if out, err := copied.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return func(command string) (string, error) {
			out, err := exec.CommandContext(t.Context(), "limactl", "shell", "--workdir", "/", name, "sudo", "sh", "-c", command).Output()
			return strings.TrimSpace(string(out)), err
		}
	})
}

// linuxShell runs a command as root on a Linux machine.
type linuxShell func(command string) (string, error)

func linuxAgent(t *testing.T, arch string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "numbat-agent")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "../../cmd/numbat-agent")
	build.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0", "GOARCH="+arch)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return bin
}

// compareEach runs the agent on several machines, and compares what Numbat finds with what their package managers say.
func compareEach(t *testing.T, names []string, start func(t *testing.T, name string) linuxShell) {
	st := must(store.Open(":memory:"))
	defer st.Close()
	e := vuln.NewEngine(st)
	if file := os.Getenv("NUMBAT_DATASET"); file != "" {
		d, err := e.ReadDataset(t.Context(), must(os.Open(file)))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		if err := e.StartImport(t.Context(), d, func(err error) { done <- err }); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	} else if err := e.LoadBuiltIn(t.Context()); err != nil {
		t.Fatal(err)
	}
	slots := make(chan struct{}, 4)
	t.Run("each", func(t *testing.T) {
		for _, name := range names {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				slots <- struct{}{}
				defer func() { <-slots }()
				shell := start(t, name)
				var snap protocol.TelemetrySnapshot
				if err := json.Unmarshal([]byte(must(shell("/usr/local/bin/numbat-agent --print-telemetry"))), &snap); err != nil {
					t.Fatal(err)
				}
				dev := &store.Device{ID: name, Hostname: name}
				applySnapshot(dev, &snap, time.Now())
				if err := st.UpsertDevice(t.Context(), dev, ""); err != nil {
					t.Fatal(err)
				}
				if _, err := e.EvaluateDevice(t.Context(), name); err != nil {
					t.Fatal(err)
				}
				source := map[string]string{}
				for i := range snap.InstalledSoftware {
					sw := &snap.InstalledSoftware[i]
					source[sw.Name] = cmp.Or(sw.Build().SourceName, sw.Name)
					if from := source[sw.Name]; strings.HasPrefix(sw.Name, "kernel") && !strings.Contains(from, "firmware") || (strings.HasPrefix(from, "linux-") && !strings.HasPrefix(from, "linux-firmware") && !strings.HasPrefix(from, "linux-base")) {
						source[sw.Name] = "Linux kernel"
					}
				}
				numbat := map[string]bool{}
				for _, f := range must(st.ListVulnFindings(t.Context(), name, "", "", false)) {
					if !strings.Contains(f.RemediationHint, "Ubuntu Pro") {
						if f.SoftwareName == "Linux kernel" && !numbat[f.SoftwareName] {
							t.Logf("it runs %s. %s", snap.OSBuild, f.RemediationHint)
						}
						numbat[f.SoftwareName] = true
					}
				}
				after := must(st.GetDevice(t.Context(), name))
				if after.Unchecked == store.UncheckedNoData {
					t.Skipf("there is no data for %s", snap.OSName)
				}
				if p := after.SecurityPosture; !after.Knows(protocol.SectionUpdates) || p.OSPatchesPending != len(numbat) {
					t.Errorf("it says %d updates are waiting, and Numbat found %d", p.OSPatchesPending, len(numbat))
				}
				security, offered := nativeUpdates(t, shell, source)
				var missed, alarms []string
				for name := range security {
					if !numbat[name] {
						missed = append(missed, name)
					}
				}
				for name := range numbat {
					if !offered[name] {
						alarms = append(alarms, name)
					}
				}
				if len(security) == 0 {
					// Its own tools do not say which updates are for security, so these are for a person to look at.
					var rest []string
					for name := range offered {
						if !numbat[name] {
							rest = append(rest, name)
						}
					}
					slices.Sort(rest)
					t.Logf("offered, and not listed by Numbat: %v", rest)
				}
				slices.Sort(missed)
				slices.Sort(alarms)
				t.Logf("%s, %d packages: %d need a security update by its own tools, %d by Numbat, %d critical. Missed: %v. Not offered: %v", snap.OSName, len(source), len(security), len(numbat), after.SecurityPosture.OSCriticalPending, missed, alarms)
				// Debian and Ubuntu mark some updates as security that have no CVE, such as time zones, a certificate that is no
				// longer trusted, and a repair to an earlier fix. A mirror can also be a day behind the advisories.
				if len(missed) > max(2, len(security)/10) || len(alarms) > 1 {
					t.Errorf("missed %v, and reported %v that the distribution does not offer", missed, alarms)
				}
			})
		}
	})
}

var (
	zypperPatch = regexp.MustCompile(`(?m)^[^|]*\|\s*(\S+)\s*\|\s*security`)
	zypperFixes = regexp.MustCompile(`(?m)^\s+(?:Conflicts\s*:\s*\[\d+\]\s*)?(\S+?)(?:\.(?:x86_64|aarch64|noarch))? < `)
	zypperLine  = regexp.MustCompile(`(?m)^v\s*\|[^|]*\|\s*(\S+)`)
	aptLine     = regexp.MustCompile(`(?m)^Inst (\S+) \[[^\]]*\] \(\S+ ([^)]*)`)
	dnfLine     = regexp.MustCompile(`(?m)^(\S+)\.(?:x86_64|aarch64|noarch)\s+\S+\s+\S+\s*$`)
	secLine     = regexp.MustCompile(`(?m)/Sec\.\s+(\S+)-[^-\s]+-[^-\s]+$`)
)

// nativeUpdates asks apt or dnf what can be updated, and which of those are security updates. Both are by source package.
func nativeUpdates(t *testing.T, shell linuxShell, source map[string]string) (security, offered map[string]bool) {
	t.Helper()
	security, offered = map[string]bool{}, map[string]bool{}
	// Package mirrors and proxies turn requests away now and then.
	run := func(command string) string {
		t.Helper()
		out, err := shell("for i in 1 2 3 4 5 6 7 8; do " + command + " && exit; sleep 5; done; exit 1")
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		return out
	}
	if _, err := shell("command -v apt-get"); err == nil {
		run(`apt-get update 2>&1 | tee /tmp/out >/dev/null; ! grep -q "^Err\|^E:\|^W: Failed" /tmp/out`)
		for _, m := range aptLine.FindAllStringSubmatch(run("apt-get -s dist-upgrade"), -1) {
			offered[source[m[1]]] = true
			if strings.Contains(strings.ToLower(m[2]), "security") {
				security[source[m[1]]] = true
			}
		}
		return security, offered
	}
	if _, err := shell("command -v zypper"); err == nil {
		run("zypper -q --non-interactive --gpg-auto-import-keys refresh")
		for _, m := range zypperLine.FindAllStringSubmatch(run("zypper -q --non-interactive list-updates"), -1) {
			offered[source[m[1]]] = true
		}
		patches := ""
		for _, m := range zypperPatch.FindAllStringSubmatch(run("zypper -q --non-interactive list-patches --category security"), -1) {
			patches += " " + m[1]
		}
		if patches != "" {
			for _, m := range zypperFixes.FindAllStringSubmatch(run("zypper -q --non-interactive info -t patch"+patches), -1) {
				if name := source[m[1]]; offered[name] {
					security[name] = true
				}
			}
		}
		return security, offered
	}
	if _, err := shell("command -v tdnf && ! command -v dnf"); err == nil {
		// Azure Linux does not say which of its updates are for security.
		for _, m := range dnfLine.FindAllStringSubmatch(run("tdnf -q list upgrades > /tmp/out 2>&1; ! grep Error /tmp/out && cat /tmp/out"), -1) {
			offered[source[m[1]]] = true
		}
		return security, offered
	}
	latest := ""
	if release, _ := shell("cat /etc/os-release"); strings.Contains(release, "Amazon Linux") {
		latest = " --releasever=latest"
	}
	for _, m := range dnfLine.FindAllStringSubmatch(run("dnf -q"+latest+" list --upgrades 2>/dev/null || dnf -q --disableplugin=subscription-manager check-update >/dev/null 2>&1"), -1) {
		offered[source[m[1]]] = true
	}
	for _, m := range secLine.FindAllStringSubmatch(run("dnf -q"+latest+" updateinfo list --security 2>/dev/null"), -1) {
		if name := source[strings.TrimSuffix(m[1], ".")]; name != "" {
			security[name] = true
		}
	}
	return security, offered
}
