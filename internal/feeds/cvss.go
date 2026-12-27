package feeds

import (
	"math"
	"strings"
)

// BaseScore works out the base score of a CVSS 3 vector, as section 7.1 of the specification says to. Other versions
// are not scored.
func BaseScore(vector string) (float64, bool) {
	if !strings.HasPrefix(vector, "CVSS:3.") {
		return 0, false
	}
	m := metrics(vector)
	changed := m["S"] == "C"
	weight := func(metric string, values map[string]float64) float64 {
		if w, ok := values[m[metric]]; ok {
			return w
		}
		return math.NaN()
	}
	privileges := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		privileges["L"], privileges["H"] = 0.68, 0.5
	}
	harm := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	exploit := 8.22 * weight("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}) * weight("AC", map[string]float64{"L": 0.77, "H": 0.44}) *
		weight("PR", privileges) * weight("UI", map[string]float64{"N": 0.85, "R": 0.62})
	impact := 1 - (1-weight("C", harm))*(1-weight("I", harm))*(1-weight("A", harm))
	if changed {
		impact = 7.52*(impact-0.029) - 3.25*math.Pow(impact-0.02, 15)
	} else {
		impact *= 6.42
	}
	if math.IsNaN(exploit) || math.IsNaN(impact) || (m["S"] != "U" && !changed) {
		return 0, false
	}
	if impact <= 0 {
		return 0, true
	}
	score := impact + exploit
	if changed {
		score *= 1.08
	}
	// Round up to one decimal place, without being fooled by how computers store fractions.
	n := math.Round(min(score, 10) * 100000)
	if math.Mod(n, 10000) == 0 {
		return n / 100000, true
	}
	return (math.Floor(n/10000) + 1) / 10, true
}
