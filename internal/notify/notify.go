package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/store"
)

// Event represents a high-signal sovereign security alert emitted by Numbat.
type Event struct {
	EventType string            `json:"event_type"` // sla.48h_breach, vuln.artex_detected, heal.ring_halted, audit.chain_corrupted, alert.test
	Severity  string            `json:"severity"`   // critical, high, medium, info
	Title     string            `json:"title"`
	Summary   string            `json:"summary"`
	Facts     map[string]string `json:"facts,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
}

// Dispatcher turns events into alerts for each subscribed channel, and sends them.
type Dispatcher struct {
	store      *store.Store
	client     *deliver.Client
	hmacSecret []byte
	queued     func() // called when there is something to send
	sending    sync.Mutex
}

// NewDispatcher makes a Dispatcher. Webhooks are signed with hmacSecret, if there is one.
func NewDispatcher(st *store.Store, hmacSecret string, client *deliver.Client) *Dispatcher {
	return &Dispatcher{store: st, client: client, hmacSecret: []byte(hmacSecret), queued: func() {}}
}

// OnQueued sets what to call when there is something to send. It must not block.
func (d *Dispatcher) OnQueued(f func()) { d.queued = f }

// CheckURL reports whether a channel address can be used.
func (d *Dispatcher) CheckURL(address string) error { return d.client.CheckURL(address) }

// Dispatch queues an event for every channel that wants it. DeliverDue sends it, so a slow or broken channel
// never holds up the work that raised the alert.
func (d *Dispatcher) Dispatch(ctx context.Context, ev Event) ([]store.AlertEvent, error) {
	return d.queue(ctx, ev, func(ch *store.AlertChannel) bool {
		return ch.Enabled && channelMatchesEvent(ch.EventTypes, ev.EventType)
	})
}

func (d *Dispatcher) queue(ctx context.Context, ev Event, wants func(*store.AlertChannel) bool) ([]store.AlertEvent, error) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	channels, err := d.store.ListAlertChannels(ctx)
	if err != nil {
		return nil, err
	}
	queued := make([]store.AlertEvent, 0)
	for i := range channels {
		ch := &channels[i]
		if !wants(ch) {
			continue
		}
		rec := store.AlertEvent{
			ID: uuid.NewString(), ChannelID: ch.ID, ChannelName: ch.Name, Provider: ch.Provider, EventType: ev.EventType, Severity: ev.Severity,
			Title: ev.Title, Summary: ev.Summary, Payload: FormatPayload(ch.Provider, ev), CreatedAt: ev.Timestamp,
			Delivery: store.Delivery{Status: deliver.Waiting},
		}
		if err := d.store.CreateAlertEvent(ctx, &rec); err != nil {
			return queued, err
		}
		queued = append(queued, rec)
	}
	if len(queued) > 0 {
		d.queued()
	}
	return queued, nil
}

// Test sends an event to one channel now, whatever it is subscribed to, and returns what happened.
func (d *Dispatcher) Test(ctx context.Context, channelID string, ev Event) (*store.AlertEvent, error) {
	queued, err := d.queue(ctx, ev, func(ch *store.AlertChannel) bool { return ch.ID == channelID })
	if err != nil || len(queued) == 0 {
		return nil, err
	}
	if err := d.DeliverDue(ctx); err != nil {
		return nil, err
	}
	recent, err := d.store.ListAlertEvents(ctx, 200)
	if err != nil {
		return nil, err
	}
	for i := range recent {
		if recent[i].ID == queued[0].ID {
			return &recent[i], nil
		}
	}
	return &queued[0], nil
}

// DeliverDue sends every alert that is waiting and due.
func (d *Dispatcher) DeliverDue(ctx context.Context) error {
	d.sending.Lock()
	defer d.sending.Unlock()
	due, err := d.store.DueAlerts(ctx, time.Now())
	if err != nil || len(due) == 0 {
		return err
	}
	list, err := d.store.ListAlertChannels(ctx)
	if err != nil {
		return err
	}
	channels := make(map[string]store.AlertChannel, len(list))
	for _, ch := range list {
		channels[ch.ID] = ch
	}
	for _, ev := range due {
		out := deliver.Outcome{Status: deliver.Failed, Error: "the channel was deleted"}
		if ch, ok := channels[ev.ChannelID]; ok {
			body, err := json.Marshal(ev.Payload)
			if err != nil {
				return err
			}
			header := http.Header{}
			if len(d.hmacSecret) > 0 {
				header.Set("X-Numbat-Signature-256", SignPayload(d.hmacSecret, body))
			}
			out = d.client.Post(ctx, ch.URL, header, body, ev.Attempts+1)
		}
		if ctx.Err() != nil {
			return ctx.Err() // shutting down, so this attempt says nothing about the channel
		}
		if out.Error != "" {
			log.Printf("alert to %s: %s", ev.ChannelName, out.Error)
		}
		if err := d.store.SaveAlertDelivery(ctx, ev.ID, store.Delivery{Status: out.Status, Attempts: ev.Attempts + 1, NextAttemptAt: out.RetryAt, Error: out.Error}); err != nil {
			return err
		}
	}
	return nil
}

// FormatPayload produces a Microsoft Teams Adaptive Card envelope or signed generic JSON alert payload.
func FormatPayload(provider string, ev Event) map[string]any {
	if strings.EqualFold(provider, "teams") {
		facts := make([]map[string]string, 0, len(ev.Facts)+2)
		facts = append(facts,
			map[string]string{"title": "Event", "value": ev.EventType},
			map[string]string{"title": "Severity", "value": strings.ToUpper(ev.Severity)},
		)
		keys := make([]string, 0, len(ev.Facts))
		for k := range ev.Facts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			facts = append(facts, map[string]string{"title": k, "value": ev.Facts[k]})
		}
		return map[string]any{
			"type": "message",
			"attachments": []map[string]any{
				{
					"contentType": "application/vnd.microsoft.card.adaptive",
					"content": map[string]any{
						"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
						"type":    "AdaptiveCard",
						"version": "1.4",
						"body": []map[string]any{
							{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": true, "text": "[Numbat] " + ev.Title},
							{"type": "TextBlock", "wrap": true, "text": ev.Summary},
							{"type": "FactSet", "facts": facts},
						},
					},
				},
			},
		}
	}

	return map[string]any{
		"source":     "numbat",
		"event_type": ev.EventType,
		"severity":   ev.Severity,
		"title":      ev.Title,
		"summary":    ev.Summary,
		"facts":      ev.Facts,
		"timestamp":  ev.Timestamp.UTC().Format(time.RFC3339),
	}
}

func channelMatchesEvent(configured []string, eventType string) bool {
	if len(configured) == 0 || eventType == "alert.test" {
		return true
	}
	for _, c := range configured {
		if c == "*" || strings.EqualFold(c, eventType) {
			return true
		}
	}
	return false
}

// SignPayload computes the canonical X-Numbat-Signature-256 HMAC-SHA256 header value.
func SignPayload(secret, rawBody []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(rawBody)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// SampleEvent builds a representative non-secret alert Event for SOAR / Teams Workflow schema testing.
func SampleEvent(eventType, orgName string) Event {
	if strings.TrimSpace(orgName) == "" {
		orgName = "Example Agency"
	}
	now := time.Now().UTC()
	sample := func(ev Event) Event {
		ev.Facts["Organisation"], ev.Timestamp = orgName, now
		return ev
	}
	switch strings.ToLower(strings.TrimSpace(eventType)) {
	case "attack_path.risk_gate_breached":
		return sample(OverTheLimit("Everything, every day", 11, 5, 88, 0))
	case "sla.48h_breach":
		return Event{
			EventType: "sla.48h_breach",
			Severity:  "critical",
			Title:     "1 urgent fix past the 48-hour deadline",
			Summary:   "Numbat allows 48 hours to fix a vulnerability when attackers are using it. This one, on an internet-facing endpoint, is overdue.",
			Facts: map[string]string{
				"Organisation": orgName,
				"CVE":          "CVE-2025-3248",
				"Endpoint":     "CBR-EDGE-IIS01",
			},
			Timestamp: now,
		}
	case "heal.ring_halted":
		return Event{
			EventType: "heal.ring_halted",
			Severity:  "high",
			Title:     "Rollout stopped after failures: Turn off SMBv1",
			Summary:   "1 of 3 canary endpoints failed, which is over the 25% limit. The other endpoints were left alone.",
			Facts: map[string]string{
				"Organisation": orgName,
				"Group":        "canary",
				"Failed":       "1 of 3",
				"Limit":        "25%",
			},
			Timestamp: now,
		}
	case "audit.chain_corrupted":
		return sample(AuditAltered(142, "its hash is not the one that entry 143 recorded"))
	case "attack_path.sla_overdue":
		return sample(PathsNeedAttention(2, 1, []string{"david.patel@southerncross.gov.au"}))
	default:
		return sample(NewCriticalPaths(1, 6, 22, "the daily check"))
	}
}
