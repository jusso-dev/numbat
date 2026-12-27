package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// TestSovereignDeploymentSecurityInvariants checks Docker, Azure Bicep, AKS, and CI manifests
// so production hardening controls cannot silently regress.
func TestSovereignDeploymentSecurityInvariants(t *testing.T) {
	root := filepath.Join("..", "..")

	mustContain := func(relPath string, substrings ...string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, relPath))
		if err != nil {
			t.Fatalf("read %s: %v", relPath, err)
		}
		text := string(raw)
		for _, sub := range substrings {
			if !strings.Contains(text, sub) {
				t.Errorf("%s missing required security invariant %q", relPath, sub)
			}
		}
		if strings.Contains(strings.ToLower(text), "codebuild") {
			t.Errorf("%s must never reference AWS CodeBuild", relPath)
		}
		if strings.Contains(text, "\u2014") {
			t.Errorf("%s must not contain em dashes", relPath)
		}
	}

	mustContain("Dockerfile",
		"FROM golang:1.26-alpine",
		"USER 65532:65532",
		"NUMBAT_DEMO_MODE=false",
		"HEALTHCHECK",
	)
	mustContain("docker-compose.yml",
		`NUMBAT_DEMO_MODE: "false"`,
		`"127.0.0.1:8480:8480"`,
	)
	mustContain("docker-compose.demo.yml",
		"numbat_demo_data:/data",
	)
	mustContain("deploy/azure/main.bicep",
		"param location string = 'australiaeast'",
		"param internalOnly bool = true",
		"internal: internalOnly",
		"external: true",              // reachable from the virtual network. With false, nothing outside the environment could connect
		"storageType: 'NfsAzureFile'", // SQLite is not safe on SMB
		"defaultAction: 'Deny'",
		"maxReplicas: 1",
		"keyvault-access.bicep",
		"minimumTlsVersion: 'TLS1_2'",
		"allowBlobPublicAccess: false",
		"NUMBAT_DEMO_MODE', value: 'false'",
		"NUMBAT_COOKIE_SECURE', value: 'true'",
		"NUMBAT_ALLOW_ALERT_HTTP', value: 'false'",
		"NUMBAT_ALLOW_PSA_HTTP', value: 'false'",
		"NUMBAT_ENTRA_GROUP_ROLE_MAP",
		"keyVaultUrl:",
	)
	mustContain("docs/azure-container-apps.md",
		"entraGroupRoleMap",
		"numbat-alert-hmac-secret",
		"Application.Read.All",
		"**Settings**",
	)
	mustContain("deploy/k8s/deployment.yaml",
		"runAsNonRoot: true",
		"runAsUser: 65532",
		"automountServiceAccountToken: false",
		"seccompProfile:",
		"allowPrivilegeEscalation: false",
		"readOnlyRootFilesystem: true",
		`drop: ["ALL"]`,
		`value: "false"`,
		`value: "true"`,
	)
	mustContain("docker-compose.yml",
		"127.0.0.1:8480:8480",
		"no-new-privileges:true",
		"read_only: true",
		"healthcheck:",
	)
	mustContain(".github/workflows/ci.yml",
		"runs-on: ubuntu-latest",
		"contents: read",
		"go-version-file: go.mod",
		"./deploy/scripts/verify.sh",
	)
	// Anybody can open a pull request on a public repository, and what is in it then runs there.
	if ci, err := os.ReadFile(filepath.Join(root, ".github/workflows/ci.yml")); err != nil || strings.Contains(string(ci), "self-hosted") || strings.Contains(string(ci), "pull_request_target") {
		t.Errorf("%v: strangers could run code on a computer of ours, or with our secrets", err)
	}
	// Kubernetes adds policies up. A second one would open again what somebody closed in the first.
	policies := 0
	files, err := filepath.Glob(filepath.Join(root, "deploy/k8s/*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		policies += strings.Count(string(raw), "kind: NetworkPolicy")
	}
	if policies != 1 {
		t.Errorf("%d network policies for the same pods", policies)
	}
	mustContain("deploy/k8s/networkpolicy.yaml",
		"kind: NetworkPolicy",
		"numbat-access: ingress",
		"- Ingress",
		"- Egress",
	)
	mustContain("cmd/numbat-server/main.go",
		"ReadHeaderTimeout:",
		"ReadTimeout:",
		"WriteTimeout:",
		"IdleTimeout:",
		"NUMBAT_ENTRA_GROUP_ROLE_MAP",
	)
	for _, docPath := range []string{
		"README.md",
		"docs/architecture-and-trust.md",
		"docs/cloudflare.md",
		"docs/intune-deployment.md",
		"docs/operations-and-monitoring.md",
		"docs/security-and-cryptography.md",
	} {
		mustContain(docPath, "Numbat")
	}
	mustContain("deploy/cloudflare/cloudflare.config.ts",
		`schedulingPolicy: "durable-object"`,
		`NUMBAT_DEMO_MODE: bindings.text("false")`,
		`NUMBAT_COOKIE_SECURE: bindings.text("true")`,
		`NUMBAT_PROXY_COUNT: bindings.text("1")`,
		`bindings.r2({ name: "numbat-state" })`,
		"bindings.secret()",
	)
	mustContain("deploy/cloudflare/src/index.ts",
		`out.NUMBAT_DEMO_MODE = "false"`,
		`out.NUMBAT_COOKIE_SECURE = "true"`,
		`out.NUMBAT_PROXY_COUNT = "1"`,
		"interceptOutboundHttp",
		"CF-Connecting-IP",
		"X-Numbat-Epoch",
	)
	mustContain("docker-compose.cloudflare.yml",
		`NUMBAT_PROXY_COUNT: "1"`,
		"read_only: true",
		"no-new-privileges:true",
		"CLOUDFLARE_TUNNEL_TOKEN",
		"http://numbat-server:8480",
	)
	mustContain("docs/cloudflare.md",
		"NUMBAT_SESSION_SECRET",
		"Cloudflare Access",
		"/api/v1/agent/*",
		"/downloads/*",
		"/api/v1/health",
	)
	// Guard Cloudflare deployment manifests and docs against hardcoded secrets or legacy Wrangler configs.
	for _, legacy := range []string{"deploy/cloudflare/wrangler.jsonc", "deploy/cloudflare/wrangler.json", "deploy/cloudflare/wrangler.toml"} {
		if _, err := os.Stat(filepath.Join(root, legacy)); err == nil {
			t.Errorf("%s must not exist; use deploy/cloudflare/cloudflare.config.ts", legacy)
		}
	}
	hardcodedSecretRe := regexp.MustCompile(`(?i)(-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|(NUMBAT_SESSION_SECRET|NUMBAT_ENTRA_CLIENT_SECRET|NUMBAT_GRAPH_CLIENT_SECRET|NUMBAT_ALERT_HMAC_SECRET|NUMBAT_NVD_API_KEY|TUNNEL_TOKEN)\s*[:=]\s*["'][^"$][^"']{8,})`)
	for _, relPath := range []string{
		"deploy/cloudflare/cloudflare.config.ts",
		"deploy/cloudflare/src/index.ts",
		"docker-compose.cloudflare.yml",
		"docs/cloudflare.md",
	} {
		raw, err := os.ReadFile(filepath.Join(root, relPath))
		if err != nil {
			t.Fatalf("read %s: %v", relPath, err)
		}
		if hardcodedSecretRe.Match(raw) {
			t.Errorf("%s appears to contain a hardcoded secret or token", relPath)
		}
	}
}

// TestBenchmarkCatalogueAndAgentAllowlistParity guarantees that what an approver reads is exactly what the
// agent runs, and that neither side knows a fix the other does not.
func TestBenchmarkCatalogueAndAgentAllowlistParity(t *testing.T) {
	fixes := heal.BenchmarkFixCatalogue()
	ids := protocol.HardeningScriptIDs()
	if len(fixes) != len(ids) || len(ids) < 8 {
		t.Fatalf("catalogue lists %d fixes, agent allowlist has %d", len(fixes), len(ids))
	}
	for _, fix := range fixes {
		script, ok := protocol.LookupHardeningScript(fix.ID)
		if !ok || script.PowerShell == "" || fix.CommandPreview != script.PowerShell {
			t.Errorf("fix %q: preview shown for approval differs from the script the agent runs", fix.ID)
		}
	}
}

// TestOpenAPIRouteParity guarantees that every HTTP route registered in server.go
// under /api/v1/ or /downloads/ is documented with matching HTTP method in openapi.yaml.
func TestOpenAPIRouteParity(t *testing.T) {
	srvRaw, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatalf("read server.go: %v", err)
	}
	oaRaw, err := os.ReadFile("openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	if strings.Contains(string(oaRaw), "\u2014") {
		t.Fatal("openapi.yaml must not contain em dashes")
	}

	routeRe := regexp.MustCompile(`HandleFunc\("(GET|POST|PUT|PATCH|DELETE) (/(?:api/v1|downloads)[^"]*)"`)
	registered := routeRe.FindAllStringSubmatch(string(srvRaw), -1)
	if len(registered) < 100 {
		t.Fatalf("expected >= 100 registered sovereign API routes in server.go, found %d", len(registered))
	}

	pathLineRe := regexp.MustCompile(`^  (/[^:]+):$`)
	methodLineRe := regexp.MustCompile(`^    (get|post|put|patch|delete):$`)
	documented := make(map[string]map[string]bool)
	currentPath := ""
	for _, line := range strings.Split(string(oaRaw), "\n") {
		if m := pathLineRe.FindStringSubmatch(line); len(m) == 2 {
			currentPath = m[1]
			if documented[currentPath] == nil {
				documented[currentPath] = map[string]bool{}
			}
			continue
		}
		if currentPath != "" {
			if m := methodLineRe.FindStringSubmatch(line); len(m) == 2 {
				documented[currentPath][strings.ToUpper(m[1])] = true
			}
		}
	}

	var missing []string
	for _, match := range registered {
		method, path := match[1], match[2]
		if !documented[path][method] {
			missing = append(missing, method+" "+path)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("openapi.yaml missing %d registered route(s):\n  %s", len(missing), strings.Join(missing, "\n  "))
	}
}
