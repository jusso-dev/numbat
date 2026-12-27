package api

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
)

func TestConnectionsIncludesLiveCloudServicesAndExcludesDemoOrSecrets(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	const (
		secretValue = "super-secret-cloud-credential-xyz"
		tenantID    = "11111111-2222-3333-4444-555555555555"
		clientID    = "66666666-7777-8888-9999-000000000000"
		devOpsOrg   = "southern-cross-devops"
		atlSite     = "https://southerncross.atlassian.net"
	)

	liveCloud := cloud.NewConnector(st, cloud.Config{
		Azure: cloud.AzureConfig{
			TenantID:     tenantID,
			ClientID:     clientID,
			ClientSecret: secretValue,
		},
		DevOps: cloud.DevOpsConfig{
			Organisation: devOpsOrg,
			App: cloud.AzureConfig{
				TenantID:     tenantID,
				ClientID:     clientID,
				ClientSecret: secretValue,
			},
		},
		Atlassian: cloud.AtlassianConfig{Site: atlSite},
	})

	t.Run("demo mode returns empty list even with live cloud config", func(t *testing.T) {
		srv := NewServer(Dependencies{
			Store: st,
			Auth:  auth.NewService(st, auth.Config{SessionSecret: "connections-test-secret-32-bytes", LocalDemoAuth: true}),
			M365:  m365.NewDemoConnector(st),
			Cloud: liveCloud,
		})
		got, err := srv.connections(ctx)
		if err != nil {
			t.Fatalf("connections: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("expected empty list in demo mode, got %+v", got)
		}
	})

	t.Run("live mode lists Azure, Azure DevOps and Atlassian hosts without secrets", func(t *testing.T) {
		srv := NewServer(Dependencies{
			Store: st,
			Auth:  auth.NewService(st, auth.Config{SessionSecret: "connections-test-secret-32-bytes", LocalDemoAuth: false}),
			M365:  m365.NewConnector(st, m365.GraphConfig{}),
			Cloud: liveCloud,
		})
		got, err := srv.connections(ctx)
		if err != nil {
			t.Fatalf("connections: %v", err)
		}
		raw, _ := json.Marshal(got)
		if strings.Contains(string(raw), secretValue) || strings.Contains(string(raw), tenantID) || strings.Contains(string(raw), clientID) {
			t.Fatalf("connections leaked credential or tenant identifiers: %s", string(raw))
		}
		var hosts []string
		for _, c := range got {
			hosts = append(hosts, c.Hosts...)
			if c.Sends != "Read requests only" {
				t.Errorf("expected read-only cloud connection description, got %+v", c)
			}
		}
		for _, want := range []string{"management.azure.com", "dev.azure.com", "southerncross.atlassian.net"} {
			if !slices.Contains(hosts, want) {
				t.Errorf("missing expected cloud host %q in %v", want, hosts)
			}
		}
	})

	t.Run("sample or nil cloud connector returns no cloud entries", func(t *testing.T) {
		sampleCloud := cloud.NewConnector(st, cloud.Config{
			Atlassian: cloud.AtlassianConfig{Site: atlSite},
		})
		sampleCloud.UseSample()
		for name, conn := range map[string]*cloud.Connector{
			"nil":    nil,
			"sample": sampleCloud,
		} {
			srv := NewServer(Dependencies{
				Store: st,
				Auth:  auth.NewService(st, auth.Config{SessionSecret: "connections-test-secret-32-bytes", LocalDemoAuth: false}),
				M365:  m365.NewConnector(st, m365.GraphConfig{}),
				Cloud: conn,
			})
			got, err := srv.connections(ctx)
			if err != nil {
				t.Fatalf("%s: connections: %v", name, err)
			}
			if len(got) != 0 {
				t.Fatalf("%s: expected no cloud connections, got %+v", name, got)
			}
		}
	})
}
