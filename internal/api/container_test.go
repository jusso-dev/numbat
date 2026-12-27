package api

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestContainerImage builds the image from this checkout and runs it the way the Kubernetes and Compose files do. It needs
// a local Docker and the internet, so it only runs when asked, with the name of the Docker context to use:
//
//	NUMBAT_CONTAINER_IMAGE=colima go test ./internal/api -run TestContainerImage -v
func TestContainerImage(t *testing.T) {
	where := os.Getenv("NUMBAT_CONTAINER_IMAGE")
	if where == "" {
		t.Skip("set NUMBAT_CONTAINER_IMAGE to the name of a local Docker context")
	}
	docker := func(args ...string) (string, error) {
		out, err := exec.CommandContext(t.Context(), "docker", append([]string{"--context", where}, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	const image = "numbat-container-test"
	if out, err := docker("build", "--quiet", "--tag", image, "../.."); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "--context", where, "image", "rm", "--force", image).Run() })

	run := func(env ...string) string {
		t.Helper()
		args := []string{"run", "--detach", "--label", "numbat-test", "--read-only", "--tmpfs", "/tmp", "--volume", "/data", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"}
		for _, e := range env {
			args = append(args, "--env", e)
		}
		box, err := docker(append(args, image)...)
		if err != nil {
			t.Fatalf("run: %v\n%s", err, box)
		}
		t.Cleanup(func() { _ = exec.Command("docker", "--context", where, "rm", "--force", "--volumes", box).Run() })
		return box
	}

	unset := run()
	if code, _ := docker("wait", unset); code == "0" {
		t.Error("it stopped without an error when nothing was configured")
	}
	if out, _ := docker("logs", unset); !strings.Contains(out, "NUMBAT_ENTRA_TENANT_ID") {
		t.Errorf("it does not say what is missing: %s", out)
	}

	box := run("NUMBAT_ENTRA_TENANT_ID=11111111-2222-3333-4444-555555555555", "NUMBAT_ENTRA_CLIENT_ID=numbat", "NUMBAT_ENTRA_REDIRECT_URI=https://numbat.example/api/v1/auth/oidc/callback",
		"NUMBAT_SESSION_SECRET="+strings.Repeat("for-this-test-only-", 3))
	healthy := false
	for range 40 {
		if _, err := docker("exec", box, "wget", "-qO-", "http://127.0.0.1:8480/api/v1/health"); err == nil {
			healthy = true
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !healthy {
		logs, _ := docker("logs", box)
		t.Fatalf("it did not start:\n%s", logs)
	}
	for what, check := range map[string]struct{ command, want string }{
		"it does not run as root":           {"id -u", "65532"},
		"the console is there":              {"wget -qO- http://127.0.0.1:8480/", "<title>"},
		"every agent matches its checksum":  {"cd /app/downloads && sha256sum -c SHA256SUMS.txt | grep -c ': OK'", "5"},
		"agents can be downloaded":          {"wget -qO- http://127.0.0.1:8480/downloads/SHA256SUMS.txt", "numbat-agent-windows-amd64.exe"},
		"nobody gets in without signing in": {"wget -qO- http://127.0.0.1:8480/api/v1/devices 2>&1 || true", "401"},
		"the scanner is there":              {"numbat-scanner --help 2>&1 || true", "target"},
	} {
		if out, err := docker("exec", box, "sh", "-c", check.command); err != nil || !strings.Contains(out, check.want) {
			t.Errorf("%s: want %q, got %v %.300s", what, check.want, err, out)
		}
	}
}
