package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/store"
)

func TestTeamsAdaptiveCardAndHMACWebhookDispatch(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	var receivedSig string
	var receivedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedSig = r.Header.Get("X-Numbat-Signature-256")
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		receivedBody = string(buf[:n])
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_ = st.UpsertAlertChannel(ctx, store.AlertChannel{
		ID:         "ch-teams-live",
		Provider:   "teams",
		Name:       "SecOps Teams Channel",
		URL:        srv.URL,
		EventTypes: []string{"sla.48h_breach", "heal.ring_halted"},
		Enabled:    true,
	})

	disp := NewDispatcher(st, "test-hmac-secret", deliver.New(&http.Transport{}, true))
	events, err := disp.Dispatch(ctx, Event{
		EventType: "heal.ring_halted",
		Severity:  "critical",
		Title:     "Canary Rollout Auto-Halted",
		Summary:   "Failure threshold 25% breached during 7-Zip rollout.",
		Facts:     map[string]string{"Ring": "pilot", "Job": "job-99"},
	})
	if err != nil || len(events) != 1 || events[0].Status != deliver.Waiting || receivedBody != "" {
		t.Fatalf("an alert should wait its turn, so it cannot hold up the work that raised it: %+v err=%v", events, err)
	}
	if err := disp.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	if sent, _ := st.ListAlertEvents(ctx, 1); sent[0].Status != deliver.Delivered || sent[0].Attempts != 1 {
		t.Fatalf("got %+v", sent[0].Delivery)
	}
	if !strings.HasPrefix(receivedSig, "sha256=") {
		t.Fatalf("expected X-Numbat-Signature-256 HMAC header, got %q", receivedSig)
	}
	if !strings.Contains(receivedBody, "AdaptiveCard") || !strings.Contains(receivedBody, "Canary Rollout Auto-Halted") {
		t.Fatalf("expected Teams AdaptiveCard payload, got %s", receivedBody)
	}
}

func TestAlertsAreTriedAgainUntilTheChannelAnswers(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	status, hits := http.StatusServiceUnavailable, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; w.WriteHeader(status) }))
	defer srv.Close()
	_ = st.UpsertAlertChannel(ctx, store.AlertChannel{ID: "ch", Provider: "webhook", Name: "SIEM", URL: srv.URL, Enabled: true})
	d := NewDispatcher(st, "", deliver.New(&http.Transport{}, true))
	woken := 0
	d.OnQueued(func() { woken++ })
	if _, err := d.Dispatch(ctx, Event{EventType: "audit.chain_corrupted", Title: "x"}); err != nil || woken != 1 {
		t.Fatalf("woken %d times, %v", woken, err)
	}
	step := func(wantHits int, want string) store.AlertEvent {
		t.Helper()
		if err := d.DeliverDue(ctx); err != nil {
			t.Fatal(err)
		}
		all, _ := st.ListAlertEvents(ctx, 1)
		if hits != wantHits || all[0].Status != want {
			t.Fatalf("%d requests and %+v, want %d and %s", hits, all[0].Delivery, wantHits, want)
		}
		return all[0]
	}
	ev := step(1, deliver.Waiting)
	if ev.Error == "" || ev.NextAttemptAt.Before(time.Now()) {
		t.Fatalf("got %+v", ev.Delivery)
	}
	step(1, deliver.Waiting) // not due yet
	ev.NextAttemptAt = time.Now().Add(-time.Second)
	_ = st.SaveAlertDelivery(ctx, ev.ID, ev.Delivery)
	status = http.StatusAccepted
	if ev = step(2, deliver.Delivered); ev.Attempts != 2 || ev.Error != "" {
		t.Fatalf("got %+v", ev.Delivery)
	}
	step(2, deliver.Delivered)

	// A deleted channel ends the attempts instead of leaving the alert waiting for ever.
	_, _ = d.Dispatch(ctx, Event{EventType: "x", Title: "y"})
	_ = st.DeleteAlertChannel(ctx, "ch")
	step(2, deliver.Failed)
}
