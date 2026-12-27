package heal

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/store"
)

// PSAClient raises a ticket in Jira, ServiceNow, Zendesk or a webhook when Auto-Heal fails.
type PSAClient struct {
	store   *store.Store
	client  *deliver.Client
	queued  func()
	sending sync.Mutex
}

// NewPSAClient makes a PSAClient.
func NewPSAClient(st *store.Store, client *deliver.Client) *PSAClient {
	return &PSAClient{store: st, client: client, queued: func() {}}
}

// OnQueued sets what to call when there is something to send. It must not block.
func (p *PSAClient) OnQueued(f func()) { p.queued = f }

// createPath is where each system creates tickets, so that people only have to enter its address.
var createPath = map[string]string{
	"jira":       "/rest/api/2/issue",
	"servicenow": "/api/now/table/incident",
	"zendesk":    "/api/v2/tickets.json",
}

// TicketURL checks a ticketing system's address, and completes it if it is only the site.
func (p *PSAClient) TicketURL(provider, address string) (string, error) {
	address = strings.TrimSpace(address)
	if err := p.client.CheckURL(address); err != nil {
		return "", err
	}
	u, err := url.Parse(address)
	if err != nil {
		return "", err
	}
	if strings.Trim(u.Path, "/") == "" {
		u.Path = createPath[provider]
	}
	return u.String(), nil
}

// LogFailureTickets queues a ticket about a failed task for every system that wants one.
func (p *PSAClient) LogFailureTickets(ctx context.Context, job *store.HealJob, task *store.HealTask, errMsg string) ([]store.PSATicket, error) {
	configs, err := p.store.ListPSAConfigs(ctx)
	if err != nil {
		return nil, err
	}
	var queued []store.PSATicket
	for _, cfg := range configs {
		if !cfg.Enabled || !cfg.AutoCreateOnFailure {
			continue
		}
		ticket := buildProviderTicket(cfg, job, task, errMsg)
		if err := p.store.CreatePSATicket(ctx, &ticket); err != nil {
			return queued, err
		}
		queued = append(queued, ticket)
	}
	if len(queued) > 0 {
		p.queued()
	}
	return queued, nil
}

// Test creates a ticket in one system now, so that an administrator can see that it works.
func (p *PSAClient) Test(ctx context.Context, configID, requestedBy string) (*store.PSATicket, error) {
	configs, err := p.store.ListPSAConfigs(ctx)
	if err != nil {
		return nil, err
	}
	for _, cfg := range configs {
		if cfg.ID != configID {
			continue
		}
		ticket := newTicket(cfg, "Numbat test ticket", fmt.Sprintf("%s sent this from Numbat to check the connection. You can close it.", requestedBy), []string{"numbat"}, map[string]any{"event": "numbat.test"})
		if err := p.store.CreatePSATicket(ctx, &ticket); err != nil {
			return nil, err
		}
		if err := p.DeliverDue(ctx); err != nil {
			return nil, err
		}
		all, err := p.store.ListPSATickets(ctx)
		if err != nil {
			return nil, err
		}
		for i := range all {
			if all[i].ID == ticket.ID {
				return &all[i], nil
			}
		}
		return &ticket, nil
	}
	return nil, nil
}

// DeliverDue creates every ticket that is waiting and due.
func (p *PSAClient) DeliverDue(ctx context.Context) error {
	p.sending.Lock()
	defer p.sending.Unlock()
	due, err := p.store.DueTickets(ctx, time.Now())
	if err != nil || len(due) == 0 {
		return err
	}
	list, err := p.store.ListPSAConfigs(ctx)
	if err != nil {
		return err
	}
	configs := make(map[string]store.PSAConfig, len(list))
	for _, c := range list {
		configs[c.ID] = c
	}
	for _, t := range due {
		out := deliver.Outcome{Status: deliver.Failed, Error: "the ticketing system was removed"}
		if cfg, ok := configs[t.ConfigID]; ok {
			body, err := json.Marshal(t.Payload)
			if err != nil {
				return err
			}
			out = p.client.Post(ctx, cfg.URL, credentials(cfg), body, t.Attempts+1)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if out.Status == deliver.Delivered {
			t.ExternalRef = ticketNumber(t.Provider, out.Reference)
		}
		if out.Error != "" {
			log.Printf("ticket in %s: %s", t.Provider, out.Error)
		}
		if err := p.store.SaveTicketDelivery(ctx, t.ID, t.ExternalRef, store.Delivery{Status: out.Status, Attempts: t.Attempts + 1, NextAttemptAt: out.RetryAt, Error: out.Error}); err != nil {
			return err
		}
	}
	return nil
}

// credentials signs in with a user name and token if there is a user name, or with a bearer token.
func credentials(cfg store.PSAConfig) http.Header {
	h := http.Header{}
	switch {
	case cfg.Secret == "":
	case cfg.User != "":
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.User+":"+cfg.Secret)))
	default:
		h.Set("Authorization", "Bearer "+cfg.Secret)
	}
	return h
}

// ticketNumber reads the number the other system gave a new ticket.
func ticketNumber(provider string, answer []byte) string {
	var a struct {
		Key    string `json:"key"`
		Result struct {
			Number string `json:"number"`
		} `json:"result"`
		Ticket struct {
			ID json.Number `json:"id"`
		} `json:"ticket"`
	}
	if json.Unmarshal(answer, &a) != nil {
		return ""
	}
	switch provider {
	case "jira":
		return a.Key
	case "servicenow":
		return a.Result.Number
	case "zendesk":
		return a.Ticket.ID.String()
	}
	return ""
}

func buildProviderTicket(cfg store.PSAConfig, job *store.HealJob, task *store.HealTask, errMsg string) store.PSATicket {
	title := fmt.Sprintf("Auto-Heal failed: %s on %s", job.Title, task.Hostname)
	summary := fmt.Sprintf(
		"%s failed on %s, in the %s group.\n\nWhat happened: %s\nExit code: %d\nCommand: %s\nJob: %s\nTask: %s",
		job.Title, task.Hostname, task.Ring, errMsg, task.ExitCode, task.CommandPreview, job.ID, task.ID,
	)
	t := newTicket(cfg, title, summary, []string{"numbat", "auto-heal-failure", string(task.Ring)}, map[string]any{
		"event": "numbat.auto_heal.task_failed", "job_id": job.ID, "task_id": task.ID, "device_id": task.DeviceID, "hostname": task.Hostname,
		"ring": task.Ring, "exit_code": task.ExitCode, "error": errMsg,
	})
	t.HealJobID, t.HealTaskID, t.DeviceID = job.ID, task.ID, task.DeviceID
	return t
}

func newTicket(cfg store.PSAConfig, title, summary string, tags []string, webhook map[string]any) store.PSATicket {
	// Jira refuses a title of 255 characters or more, and one with a line break in it.
	title = strings.Join(strings.Fields(title), " ")
	if r := []rune(title); len(r) > 250 {
		title = strings.TrimSpace(string(r[:249])) + "…"
	}
	t := store.PSATicket{
		ID: uuid.NewString(), ConfigID: cfg.ID, Provider: cfg.Provider, Title: title, Summary: summary, Status: "open", CreatedAt: time.Now().UTC(),
		Delivery: store.Delivery{Status: deliver.Waiting},
	}
	switch cfg.Provider {
	case "jira":
		issueType := cfg.IssueType
		if issueType == "" {
			issueType = "Task" // every Jira project has it
		}
		t.Payload = map[string]any{"fields": map[string]any{
			"project": map[string]any{"key": cfg.ProjectKey}, "summary": title, "description": summary,
			"issuetype": map[string]any{"name": issueType}, "labels": tags,
		}}
	case "servicenow":
		t.Payload = map[string]any{"short_description": title, "description": summary, "urgency": "2", "impact": "2", "correlation_id": t.ID}
	case "zendesk":
		t.Payload = map[string]any{"ticket": map[string]any{
			"subject": title, "priority": "high", "comment": map[string]any{"body": summary}, "tags": tags, "external_id": t.ID,
		}}
	default:
		t.Payload = webhook
		t.Payload["ticket_id"], t.Payload["title"], t.Payload["summary"], t.Payload["occurred_at"] = t.ID, title, summary, t.CreatedAt.Format(time.RFC3339)
	}
	return t
}
