package compliance

import (
	"testing"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/kqlcheck"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestHuntingQueriesOnlyUseColumnsThatExist(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(st, vuln.NewEngine(st), m365.NewDemoConnector(st), audit.NewLogger(st.DB()))
	queries, err := e.BuildKQLHuntingPack(t.Context())
	if err != nil || len(queries) != 25 {
		t.Fatalf("%d queries, %v", len(queries), err)
	}
	seen := map[string]bool{}
	for _, q := range queries {
		seen[q.ID] = true
		for _, problem := range kqlcheck.Problems(q.KQL) {
			t.Errorf("%s: %s", q.ID, problem)
		}
	}
	for _, wantID := range []string{"KQL-ENTRA-DEVICE-JOIN", "KQL-AZURE-SQL-PUBLIC-AUDIT", "KQL-INTUNE-UNMANAGED-MOBILE", "KQL-ENTRA-RISKY-SIGNINS", "KQL-ENTRA-CA-POLICY-CHANGES", "KQL-ENTRA-PIM-ACTIVATIONS", "KQL-EXO-MAILBOX-FORWARDING", "KQL-ENTRA-SECINFO-REG", "KQL-LINUX-SSH-BRUTEFORCE", "KQL-ENTRA-DEVICE-CODE-SIGNINS"} {
		if !seen[wantID] {
			t.Errorf("missing hunting query %s", wantID)
		}
	}
}
