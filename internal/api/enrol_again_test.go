package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/agent"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestInstallingTheAgentAgain(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	newToken := func() string {
		_, plain, err := deps.Store.CreateEnrolmentToken(t.Context(), "servers", protocol.RingPilot, false, time.Hour, "test")
		if err != nil {
			t.Fatal(err)
		}
		return plain
	}
	file := filepath.Join(t.TempDir(), "agent-state.json")
	unsent := filepath.Join(filepath.Dir(file), "unsent-results.json")
	install := func(server, token string) (*agent.LocalState, string) {
		t.Helper()
		st, note, err := agent.Enrol(t.Context(), agent.EnrolOptions{ServerURL: server, Token: token, Ring: "pilot", StateFile: file})
		if err != nil {
			t.Fatal(err)
		}
		if saved, err := agent.LoadState(file); err != nil || saved.AgentToken != st.AgentToken || saved.ServerURL != st.ServerURL {
			t.Fatalf("what it uses is not what it saved: %+v %v", saved, err)
		}
		return st, note
	}

	first, _ := install(ts.URL, newToken())
	if again, note := install(ts.URL+"/", newToken()); again.DeviceID != first.DeviceID || again.AgentToken != first.AgentToken || note != "" {
		t.Errorf("an upgrade enrolled again: %s", note)
	}

	// The same server at a new address.
	moved := httptest.NewServer(NewServer(deps).Handler())
	defer moved.Close()
	if st, note := install(moved.URL, newToken()); st.DeviceID != first.DeviceID || st.ServerURL != moved.URL || !strings.Contains(note, "now reports to") {
		t.Errorf("it did not follow the server to its new address: %+v %s", st, note)
	}

	// A server that cannot say keeps its credential, whatever the reason is.
	faulty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer faulty.Close()
	older := httptest.NewServer(http.NotFoundHandler())
	defer older.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"error":"blocked"}`)) }))
	defer proxy.Close()
	for _, server := range []string{faulty.URL, older.URL, proxy.URL, "http://127.0.0.1:1"} {
		st, _, err := agent.Enrol(t.Context(), agent.EnrolOptions{ServerURL: server, Token: newToken(), StateFile: file})
		if !errors.Is(err, agent.ErrNotChecked) {
			t.Errorf("%s: an installer would say that it worked: %v", server, err)
		}
		if saved, _ := agent.LoadState(file); st == nil || saved.AgentToken != first.AgentToken || saved.ServerURL != moved.URL {
			t.Errorf("%s: it gave up a good credential: %+v", server, saved)
		}
	}

	// Removed in Numbat. Starting does not enrol it again, and installing does.
	if err := deps.Store.DeleteDevice(t.Context(), first.DeviceID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unsent, []byte(`[{"task_id":"old"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := install("", ""); st.AgentToken != first.AgentToken {
		t.Error("it enrolled without a token")
	}
	if _, _, err := agent.Enrol(t.Context(), agent.EnrolOptions{ServerURL: proxy.URL, Token: newToken(), StateFile: filepath.Join(t.TempDir(), "new.json")}); err == nil {
		t.Error("it enrolled with a proxy")
	}
	second, note := install(ts.URL, newToken())
	if second.DeviceID == first.DeviceID || !strings.Contains(note, "enrolled device") {
		t.Fatalf("it kept a credential that the server refuses: %s", note)
	}
	if _, err := os.Stat(unsent); err == nil {
		t.Error("results from the earlier enrolment are still waiting")
	}
	client := agent.NewClient(ts.URL, second.AgentToken)
	if status, err := client.Enrolment(t.Context()); err != nil || status.DeviceID != second.DeviceID {
		t.Errorf("the new credential does not work: %+v %v", status, err)
	}

	// The server lost its signing key, so this endpoint would refuse every fix.
	keys, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	old := *second
	old.SigningPublicKeyB64 = keys.PublicKeyBase64()
	if err := agent.SaveState(file, &old); err != nil {
		t.Fatal(err)
	}
	if third, _ := install(ts.URL, newToken()); third.DeviceID == second.DeviceID || third.SigningPublicKeyB64 != second.SigningPublicKeyB64 {
		t.Error("it still trusts a key that the server does not have")
	}
}

func TestAnAgentIsOnlyRefusedWhenItIsUnknown(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	_, err := agent.NewClient(ts.URL, "nonsense").Enrolment(t.Context())
	if !agent.Refused(err) {
		t.Errorf("an unknown agent has to be told: %v", err)
	}
	client := agent.NewClient(ts.URL, "nonsense")
	client.MaxRetries = 1
	_ = deps.Store.Close()
	_, err = client.Enrolment(t.Context())
	var answer *agent.StatusError
	if agent.Refused(err) || !errors.As(err, &answer) || answer.Code != http.StatusServiceUnavailable || strings.Contains(err.Error(), "sql") {
		t.Errorf("a database fault must not look like a refusal: %v", err)
	}
}
