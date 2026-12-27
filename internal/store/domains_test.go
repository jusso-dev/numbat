package store

import (
	"slices"
	"testing"
)

func TestAnEndpointIsInItsUsualDomainsUntilSomebodyChooses(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, tt := range []struct {
		id, os, name string
		internet     bool
		want         []string
	}{
		{"pc", "windows", "Windows 11 Enterprise", false, []string{"user-devices"}},
		{"mac", "darwin", "macOS Tahoe", false, []string{"user-devices"}},
		{"server", "windows", "Windows Server 2025 Datacenter", false, []string{}},
		{"web", "linux", "Ubuntu 24.04 LTS", true, []string{"boundary-services"}},
	} {
		if err := st.UpsertDevice(t.Context(), &Device{ID: tt.id, Hostname: tt.id, OS: tt.os, OSName: tt.name, InternetFacing: tt.internet}, ""); err != nil {
			t.Fatal(err)
		}
		if d, err := st.GetDevice(t.Context(), tt.id); err != nil || !slices.Equal(d.Domains, tt.want) || d.DomainsChosen {
			t.Errorf("%s is in %v, chosen %v (%v)", tt.id, d.Domains, d.DomainsChosen, err)
		}
	}

	// A choice counts instead, also when it is none at all, and an inventory does not undo it.
	for _, choice := range [][]string{{"identity-services", "privileged-environments"}, {}} {
		if err := st.SetDeviceDomains(t.Context(), "pc", choice); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertDevice(t.Context(), &Device{ID: "pc", Hostname: "pc", OS: "windows", OSName: "Windows 11 Enterprise"}, ""); err != nil {
			t.Fatal(err)
		}
		list, err := st.ListDevices(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range list {
			if d.ID == "pc" && (!slices.Equal(d.Domains, choice) || !d.DomainsChosen) {
				t.Errorf("chose %v, and it is in %v, chosen %v", choice, d.Domains, d.DomainsChosen)
			}
		}
	}
	if err := st.SetDeviceDomains(t.Context(), "nobody", nil); err == nil {
		t.Error("an endpoint that is not there was changed")
	}
}
