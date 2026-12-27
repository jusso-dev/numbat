package heal

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestCheckMaintenanceWindow(t *testing.T) {
	good := store.MaintenanceWindow{Name: " Nights ", Timezone: "Australia/Perth", Days: []string{"sunday", "Mon", "MON"}, StartHour: 22, EndHour: 5}
	if err := CheckMaintenanceWindow(&good); err != nil {
		t.Fatal(err)
	}
	if good.Name != "Nights" || strings.Join(good.Days, " ") != "Mon Sun" {
		t.Fatalf("not tidied: %+v", good)
	}
	for want, change := range map[string]func(*store.MaintenanceWindow){
		"a name":            func(w *store.MaintenanceWindow) { w.Name = " " },
		"not a time zone":   func(w *store.MaintenanceWindow) { w.Timezone = "Australia/Sydny" },
		"choose a time":     func(w *store.MaintenanceWindow) { w.Timezone = "" },
		"0 to 23":           func(w *store.MaintenanceWindow) { w.EndHour = 24 },
		"at least one day":  func(w *store.MaintenanceWindow) { w.Days = nil },
		"not a day of the ": func(w *store.MaintenanceWindow) { w.Days = []string{"Mon", "Funday"} },
	} {
		bad := good
		change(&bad)
		if err := CheckMaintenanceWindow(&bad); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
}

// windowEstate is an engine on the sample estate with only the maintenance windows given.
func windowEstate(t *testing.T, windows ...store.MaintenanceWindow) (*Engine, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "numbat.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatal(err)
	}
	old, err := st.ListMaintenanceWindows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, mw := range old {
		if err := st.DeleteMaintenanceWindow(ctx, mw.ID); err != nil {
			t.Fatal(err)
		}
	}
	for _, mw := range windows {
		if err := st.UpsertMaintenanceWindow(ctx, mw); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return NewEngine(st, nil, nil, keys), st
}

var tuesdayNight = store.MaintenanceWindow{ID: "tue", Name: "Tuesday night", Timezone: "Australia/Sydney", Days: []string{"Tue"}, StartHour: 22, EndHour: 5, Enabled: true}

func TestFixesWaitWhenEveryWindowIsOff(t *testing.T) {
	off := tuesdayNight
	off.Enabled = false
	e, _ := windowEstate(t, off)
	gate := e.windowGate(context.Background(), &store.HealJob{RespectMaintenanceWindow: true})
	if gate.Open || !strings.Contains(gate.Reason, "turned off") {
		t.Fatalf("turning every window off must not let fixes run at any time: %+v", gate)
	}
}

func TestPreflightReportsTheChosenWindow(t *testing.T) {
	always := store.MaintenanceWindow{ID: "always", Name: "Always", Timezone: "UTC", Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}, Enabled: true}
	e, _ := windowEstate(t, tuesdayNight, always)
	noon := time.Date(2026, 12, 30, 12, 0, 0, 0, loadLocationCached("Australia/Sydney"))
	e.SetNowFunc(func() time.Time { return noon })
	in := CreateJobInput{ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome", RespectMaintenanceWindow: true}

	rep, err := e.Preflight(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if rep.HeldBecause != "" {
		t.Fatalf("one window is open, so nothing holds this: %q", rep.HeldBecause)
	}
	changed := 0
	for _, n := range rep.RingBreakdown {
		changed += n
	}
	if rep.EligibleCount == 0 || changed != rep.EligibleCount {
		t.Fatalf("groups add up to %d, want the %d endpoints that would change", changed, rep.EligibleCount)
	}

	in.MaintenanceWindowID = "tue"
	if rep, err = e.Preflight(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.HeldBecause, "Tuesday night") || rep.OpensAt != "2027-01-05T11:00:00Z" {
		t.Fatalf("want it held until 10 pm next Tuesday in Sydney, got %q at %q", rep.HeldBecause, rep.OpensAt)
	}
}

func TestWindowInUse(t *testing.T) {
	ctx := context.Background()
	e, st := windowEstate(t, tuesdayNight)
	policies, _ := st.ListHealPolicies(ctx)
	for _, pol := range policies {
		if err := st.DeleteHealPolicy(ctx, pol.ID); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		got, err := e.WindowInUse(ctx, "tue")
		if err != nil || !strings.Contains(got, want) || (want == "") != (got == "") {
			t.Fatalf("want %q, got %q (%v)", want, got, err)
		}
	}
	check("")

	liam := &auth.Principal{ID: "op", Email: "liam@example.gov.au", Role: auth.RoleOperator}
	job, err := e.CreateJob(ctx, liam, CreateJobInput{
		Title: "Update Chrome", ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome", RespectMaintenanceWindow: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// It waits for any window, and this is the only one. Without it the fix would run straight away.
	check(`"Update Chrome" has not finished`)

	second := tuesdayNight
	second.ID = "second"
	if err := st.UpsertMaintenanceWindow(ctx, second); err != nil {
		t.Fatal(err)
	}
	check("")
	if err := st.DeleteMaintenanceWindow(ctx, "second"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CancelJob(ctx, liam, job.ID, "not needed"); err != nil {
		t.Fatal(err)
	}
	check("")

	pol := store.HealPolicy{Name: "Update Chrome weekly", ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", MaintenanceWindowID: "tue"}
	if err := e.CheckSavedFix(ctx, &pol); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertHealPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	check(`the saved fix "Update Chrome weekly"`)

	pol.MaintenanceWindowID = "gone"
	if err := e.CheckSavedFix(ctx, &pol); err == nil {
		t.Fatal("a saved fix cannot point at a window that does not exist")
	}
}

func TestLiveRequestNeedsAnEndpointThatAcceptsFixes(t *testing.T) {
	ctx := context.Background()
	e, st := windowEstate(t)
	devices, err := st.ListDevices(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	no := false
	for i := range devices {
		if err := st.UpdateDeviceSettings(ctx, devices[i].ID, devices[i].RolloutRing, &no, nil, "", nil); err != nil {
			t.Fatal(err)
		}
	}
	in := CreateJobInput{ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome"}
	liam := &auth.Principal{ID: "op", Email: "liam@example.gov.au", Role: auth.RoleOperator}
	if _, err := e.CreateJob(ctx, liam, in); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("a request that changes nothing should be refused, got %v", err)
	}
	in.DryRun = true
	if _, err := e.CreateJob(ctx, liam, in); err != nil {
		t.Fatalf("planning is still useful: %v", err)
	}
}

func TestNextOpeningIsOnTheHourWhereTheClockIsHalfAnHourOut(t *testing.T) {
	adl, _ := time.LoadLocation("Australia/Adelaide")
	mw := store.MaintenanceWindow{ID: "mw", Name: "Nights", Timezone: "Australia/Adelaide", StartHour: 22, EndHour: 5, Enabled: true}
	got, ok := NextWindowOpensAt(&mw, time.Date(2026, 12, 29, 14, 10, 5, 0, adl))
	if want := time.Date(2026, 12, 29, 22, 0, 0, 0, adl); !ok || !got.Equal(want) {
		t.Fatalf("next opening = %s, want %s", got.In(adl), want)
	}
}
