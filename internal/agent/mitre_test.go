package agent

import (
	"testing"

	"github.com/jusso-dev/numbat/internal/mitre"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestLocalFindingsUseCurrentTechniques(t *testing.T) {
	snap := &protocol.TelemetrySnapshot{OS: "windows", OSName: "Windows 11 Enterprise", LocalAdmins: []string{"a", "b", "c"}, SecurityPosture: protocol.SecurityPosture{
		HardeningReported: true,
		ListeningPorts:    []protocol.ListeningService{{Port: 3389, Protocol: "tcp", BindAddress: "0.0.0.0", Exposure: "all_interfaces"}, {Port: 5432, Protocol: "tcp", BindAddress: "0.0.0.0", Exposure: "all_interfaces"}},
	}}
	findings := EvaluateLocalAttackSurface(snap).Signals
	if len(findings) < 5 {
		t.Fatalf("only %d findings", len(findings))
	}
	for _, f := range findings {
		if _, ok := mitre.Techniques[f.MITRE]; f.MITRE != "" && !ok {
			t.Errorf("%s: %s is not in the list of techniques", f.Title, f.MITRE)
		}
	}
}
