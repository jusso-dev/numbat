package api

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
)

func TestIntegrationSecretsGoInButNeverComeOut(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	admin := loginAs(t, ts.URL, "admin")
	call := func(method, path string, body any) (int, string) {
		t.Helper()
		resp := doAPI(t, method, ts.URL+path, admin, body)
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw)
	}
	const hook, token = "https://prod-1.logic.azure.com/workflows/abc?sig=hook-secret", "jira-secret"

	if code, body := call(http.MethodPost, "/api/v1/alerts/channels", map[string]any{"id": "ch-1", "name": "SecOps", "provider": "teams", "endpoint_url": hook, "enabled": true}); code != http.StatusCreated {
		t.Fatalf("%d %s", code, body)
	}
	jira := map[string]any{"id": "psa-1", "name": "Jira", "provider": "jira", "endpoint_url": "https://agency.atlassian.net", "project_key": "SEC", "user": "bot@agency.gov.au", "secret": token, "enabled": true}
	if code, body := call(http.MethodPost, "/api/v1/heal/psa", jira); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	for _, c := range []struct{ method, path string }{{http.MethodGet, "/api/v1/alerts"}, {http.MethodGet, "/api/v1/heal/psa"}, {http.MethodPost, "/api/v1/settings/copy"}} {
		code, body := call(c.method, c.path, nil)
		if code != http.StatusOK || strings.Contains(body, "hook-secret") || strings.Contains(body, token) {
			t.Errorf("%s gave away a secret (%d)", c.path, code)
		}
	}
	var log strings.Builder
	if err := deps.Audit.Export(t.Context(), &log, "jsonl", audit.Filter{}); err != nil || strings.Contains(log.String(), "hook-secret") || strings.Contains(log.String(), token) || !strings.Contains(log.String(), "alerts.channel.saved") {
		t.Errorf("a secret is in the audit log, or the change is not: %v", err)
	}

	saved := func() store.PSAConfig {
		t.Helper()
		for _, c := range must(deps.Store.ListPSAConfigs(t.Context())) {
			if c.ID == "psa-1" {
				return c
			}
		}
		t.Fatal("not saved")
		return store.PSAConfig{}
	}
	// Renaming keeps the address and the secret.
	delete(jira, "endpoint_url")
	delete(jira, "secret")
	jira["name"] = "Jira cloud"
	if code, body := call(http.MethodPost, "/api/v1/heal/psa", jira); code != http.StatusOK || saved().Secret != token || saved().URL != "https://agency.atlassian.net/rest/api/2/issue" || saved().Name != "Jira cloud" {
		t.Fatalf("%d %s", code, body)
	}
	// Pointing it somewhere else does not take the saved secret along.
	jira["endpoint_url"] = "https://attacker.example"
	if code, _ := call(http.MethodPost, "/api/v1/heal/psa", jira); code != http.StatusBadRequest || !strings.Contains(saved().URL, "agency.atlassian.net") {
		t.Fatalf("got %d, and the address is now %s", code, saved().URL)
	}

	for name, body := range map[string]map[string]any{
		"plain http":  {"name": "x", "provider": "teams", "endpoint_url": "http://example.test"},
		"no address":  {"name": "x", "provider": "teams"},
		"metadata":    {"name": "x", "provider": "webhook", "endpoint_url": "https://169.254.169.254/"},
		"no name":     {"provider": "teams", "endpoint_url": "https://example.test"},
		"other kinds": {"name": "x", "provider": "smoke-signal", "endpoint_url": "https://example.test"},
	} {
		if code, _ := call(http.MethodPost, "/api/v1/alerts/channels", body); code != http.StatusBadRequest {
			t.Errorf("%s: got %d", name, code)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestConnectionsListEverythingNumbatContacts(t *testing.T) {
	ctx := t.Context()
	rig := newSignInRig(t, "")
	st := rig.store
	_ = st.UpsertAlertChannel(ctx, store.AlertChannel{Provider: "teams", Name: "SecOps", URL: "https://prod-1.logic.azure.com/x?sig=secret", Enabled: true})
	_ = st.UpsertAlertChannel(ctx, store.AlertChannel{Provider: "teams", Name: "Old", URL: "https://off.example/x"})
	_ = st.UpsertPSAConfig(ctx, store.PSAConfig{Provider: "jira", Name: "Jira", URL: "https://agency.atlassian.net/rest", Enabled: true})
	hosts := func(online, live bool) string {
		t.Helper()
		graph := m365.GraphConfig{}
		if live {
			graph = m365.GraphConfig{TenantID: "t", ClientID: "c", ClientSecret: "s"}
		}
		srv := NewServer(Dependencies{Store: st, Audit: rig.log, Auth: rig.auth, M365: m365.NewConnector(st, graph), OnlineFeeds: online})
		list, err := srv.connections(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, c := range list {
			if c.Purpose == "" || c.Sends == "" {
				t.Errorf("%+v does not say what it is for", c)
			}
			all = append(all, c.Hosts...)
		}
		return strings.Join(all, " ")
	}
	quiet, busy := hosts(false, false), hosts(true, true)
	if quiet != "127.0.0.1 prod-1.logic.azure.com agency.atlassian.net" {
		t.Errorf("got %q", quiet)
	}
	for _, want := range []string{"graph.microsoft.com", "services.nvd.nist.gov", "www.cisa.gov"} {
		if !strings.Contains(busy, want) || strings.Contains(quiet, want) {
			t.Errorf("%s should be listed only when it is used: %q", want, busy)
		}
	}
	if strings.Contains(busy, "secret") || strings.Contains(busy, "off.example") {
		t.Errorf("got %q", busy)
	}
}
