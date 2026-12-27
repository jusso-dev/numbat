package vuln

import "testing"

// The pairs come from the test suites of dpkg and rpm.
func TestPackageVersionsCompareTheWayTheirToolsDo(t *testing.T) {
	type pair struct {
		a, b string
		want int
	}
	for name, tc := range map[string]struct {
		compare func(a, b string) int
		pairs   []pair
	}{
		"dpkg": {compareDeb, []pair{
			{"2.2~rc-4", "2.2-1", -1}, {"1.0000-1", "1.0-1", 0}, {"2:2.5", "1:7.5", 1}, {"0foo-0", "0foo", 0}, {"0foo~~", "0foo~", -1}, {"0foo-0", "0foo+", -1},
			{"0foo.bar", "0foobar", 1}, {"0foo1bar-1", "0foobar-1", -1}, {"1.09", "1.9", 0}, {"1a", "1000a", -1}, {"0", "0:0-0", 0}, {"0foo~foo+Bar", "0foo~foo+bar", -1},
			{"3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.18", -1}, {"6.8.0-45.45", "6.8.0-48.48", -1}, {"6.1.0-3ubuntu0.1~esm1", "6.1.0-3ubuntu0.1~esm2", -1},
			{"3.0.15-1~deb12u1", "3.0.15-1", -1}, {"1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u7", -1},
		}},
		"rpm": {compareRPM, []pair{
			{"1.0~rc1", "1.0", -1}, {"1.0~rc1~git123", "1.0~rc1", -1}, {"1.0^git1", "1.0", 1}, {"1.0^git1", "1.01", -1}, {"1.0^20160101", "1.0.1", -1}, {"10.0001", "10.1", 0},
			{"2_0", "2.0", 0}, {"6.0.rc1", "6.0", 1}, {"xyz.4", "2", -1}, {"5.5p1", "5.5p10", -1},
			{"1:2.3.3op2-38.el9_7", "1:2.3.3op2-39.el9_8", -1}, {"3.0.7-28.el9_4", "1:3.0.7-24.el9", -1}, {"5.14.0-503.14.1.el9_5", "5.14.0-503.15.1.el9_5", -1},
			{"0:2.90-8.el10", "2.90-8.el10", 0},
		}},
	} {
		for _, p := range tc.pairs {
			if got := tc.compare(p.a, p.b); got != p.want {
				t.Errorf("%s: %s and %s gave %d, want %d", name, p.a, p.b, got, p.want)
			}
			if got := tc.compare(p.b, p.a); got != -p.want {
				t.Errorf("%s: %s and %s gave %d, want %d", name, p.b, p.a, got, -p.want)
			}
		}
	}
}
