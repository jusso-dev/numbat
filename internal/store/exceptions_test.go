package store

import (
	"context"
	"testing"
	"time"
)

func TestAcceptedRisks(t *testing.T) {
	ctx := context.Background()
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	for _, id := range []string{"a", "b"} {
		if err := st.UpsertDevice(ctx, &Device{ID: id, Hostname: id, OS: "windows"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	finding := func(cve, software string) VulnFinding {
		return VulnFinding{CVEID: cve, SoftwareName: software, Status: "open", SLADueAt: now, FirstDetectedAt: now, UpdatedAt: now}
	}
	assess := func(device string, findings ...VulnFinding) {
		t.Helper()
		if err := st.SaveDeviceFindings(ctx, device, findings); err != nil {
			t.Fatal(err)
		}
	}
	assess("a", finding("CVE-1", "Chrome"), finding("CVE-1", "Edge"), finding("CVE-2", "Chrome"))
	assess("b", finding("CVE-1", "Chrome"))
	status := func(want string) {
		t.Helper()
		all, err := st.ListVulnFindings(ctx, "", "", "", false)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range all {
			got[f.DeviceID+" "+f.CVEID+" "+f.SoftwareName] = f.Status
		}
		said := ""
		for _, k := range []string{"a CVE-1 Chrome", "a CVE-1 Edge", "a CVE-2 Chrome", "b CVE-1 Chrome"} {
			said += got[k][:1]
		}
		if said != want {
			t.Fatalf("got %q, want %q: %v", said, want, got)
		}
	}
	accept := func(ex VulnException, covers int64) string {
		t.Helper()
		ex.Reason = "because"
		if n, err := st.CreateVulnException(ctx, &ex); err != nil || n != covers {
			t.Fatalf("%+v covers %d (%v), want %d", ex, n, err, covers)
		}
		return ex.ID
	}
	later := now.Add(24 * time.Hour)
	status("oooo")

	one := accept(VulnException{CVEID: "cve-1", DeviceID: "a", SoftwareName: "chrome", ExpiresAt: later}, 1)
	status("aooo") // only that app, on that endpoint

	accept(VulnException{CVEID: "CVE-9", ExpiresAt: later}, 0)
	if all, _ := st.ListVulnExceptions(ctx); len(all) != 1 {
		t.Fatalf("a decision about nothing should not be kept, got %d", len(all))
	}

	everywhere := accept(VulnException{CVEID: "CVE-1", ExpiresAt: later}, 3)
	status("aaoa")
	if err := st.DeleteVulnException(ctx, everywhere); err != nil {
		t.Fatal(err)
	}
	status("aooo") // the narrower decision still stands

	// Time passes, and endpoint a never checks in.
	if err := st.ApplyVulnExceptions(ctx, now.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	status("oooo")
	if err := st.DeleteVulnException(ctx, one); err != nil {
		t.Fatal(err)
	}

	// Removing the software settles an accepted risk like any other.
	accept(VulnException{CVEID: "CVE-2", DeviceID: "a", ExpiresAt: later}, 1)
	status("ooao")
	assess("a", finding("CVE-1", "Chrome"), finding("CVE-1", "Edge"))
	status("ooro")
}
