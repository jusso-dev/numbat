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
	if err != nil || len(queries) != 10 {
		t.Fatalf("%d queries, %v", len(queries), err)
	}
	for _, q := range queries {
		for _, problem := range kqlcheck.Problems(q.KQL) {
			t.Errorf("%s: %s", q.ID, problem)
		}
	}
}
