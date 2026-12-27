package feeds

import "testing"

func TestReachComesFromTheVector(t *testing.T) {
	for vector, want := range map[string]Reach{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    ReachNetwork,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N":                    ReachPerson,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H":                    ReachLocal,
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H":                    ReachSignIn,
		"CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    ReachNearby,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": ReachNetwork,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": ReachPerson,
		"AV:N/AC:L/Au:N/C:P/I:P/A:P":                                      ReachUnknown,
		"AV:N/AC:L/Au:S/C:P/I:P/A:P":                                      ReachSignIn,
		"":                                                                ReachUnknown,
	} {
		if got := ReachOf(vector); got != want {
			t.Errorf("%q: got %q, want %q", vector, got, want)
		}
	}
	if !GivesControl("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N") || GivesControl("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H") {
		t.Error("a crash is not a takeover")
	}
}
