package feeds

import "strings"

// Reach is what an attacker needs before they can use a flaw. It comes from the CVSS vector.
type Reach string

const (
	ReachUnknown Reach = ""
	ReachNetwork Reach = "network" // only a network connection
	ReachNearby  Reach = "nearby"  // to be on the same local network
	ReachPerson  Reach = "person"  // someone to open or visit something
	ReachSignIn  Reach = "sign_in" // an account on the system
	ReachLocal   Reach = "local"   // to run something on it already
)

// ReachOf reads a CVSS vector, version 2 to 4. Version 2 does not say whether a person has to do something, so for a
// flaw that is otherwise open to anybody the answer is unknown.
func ReachOf(vector string) Reach {
	m := metrics(vector)
	switch {
	case m["AV"] == "L" || m["AV"] == "P":
		return ReachLocal
	case (m["PR"] != "" && m["PR"] != "N") || (m["Au"] != "" && m["Au"] != "N"):
		return ReachSignIn
	case m["UI"] != "" && m["UI"] != "N":
		return ReachPerson
	case m["AV"] == "A":
		return ReachNearby
	case m["AV"] == "N" && m["UI"] == "N":
		return ReachNetwork
	}
	return ReachUnknown
}

// GivesControl reports whether a flaw lets an attacker both read and change everything it affects, which is what taking
// a system over means. A crash or a leak does not.
func GivesControl(vector string) bool {
	m := metrics(vector)
	return (m["C"] == "H" && m["I"] == "H") || (m["VC"] == "H" && m["VI"] == "H")
}

func metrics(vector string) map[string]string {
	m := map[string]string{}
	for part := range strings.SplitSeq(vector, "/") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			m[k] = v
		}
	}
	return m
}
