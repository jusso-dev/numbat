package scheduler

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/store"
)

func TestFailedScheduledScanIsRecordedAndNotRetriedEveryMinute(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 26, 3, 0, 0, 0, time.UTC)
	sc := store.ScanSchedule{ID: "s", Name: "Head office network", ScanType: "lan", Target: "not-a-network/99", IntervalHours: 24, Enabled: true, NextRunAt: now.Format(time.RFC3339)}
	if err := st.UpsertScanSchedule(ctx, sc); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAlertChannel(ctx, store.AlertChannel{ID: "c", Provider: "webhook", Name: "Ops", URL: "https://ops.example.org", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r := &Runner{Store: st, Notify: notify.NewDispatcher(st, "secret", deliver.New(nil, false))}

	alerts := func() (n int) {
		events, err := st.ListAlertEvents(ctx, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.EventType == "scan.schedule_failed" {
				n++
			}
		}
		return n
	}
	if n, err := r.RunDueScanSchedules(ctx, now); err != nil || n != 0 {
		t.Fatalf("a scan that failed does not count as run: %d, %v", n, err)
	}
	got, err := st.GetScanSchedule(ctx, "s")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.LastError, "is not a network") || got.NextRunAt != now.Add(24*time.Hour).Format(time.RFC3339) || alerts() != 1 {
		t.Fatalf("want the reason, a try tomorrow and one alert; got %+v and %d alerts", got, alerts())
	}

	// Still failing the next day: the reason stays on show, without another alert.
	if _, err := r.RunDueScanSchedules(ctx, now.Add(25*time.Hour)); err != nil || alerts() != 1 {
		t.Fatalf("a scan that keeps failing should alert once, got %d (%v)", alerts(), err)
	}

	got.Target, got.NextRunAt = "127.0.0.1/32", now.Format(time.RFC3339)
	if err := st.UpsertScanSchedule(ctx, *got); err != nil {
		t.Fatal(err)
	}
	if n, err := r.RunDueScanSchedules(ctx, now.Add(26*time.Hour)); err != nil || n != 1 {
		t.Fatalf("it should run once the target is right: %d, %v", n, err)
	}
	if got, _ = st.GetScanSchedule(ctx, "s"); got.LastError != "" {
		t.Fatalf("the old reason should be gone, got %q", got.LastError)
	}
}
