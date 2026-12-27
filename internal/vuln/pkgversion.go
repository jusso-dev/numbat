package vuln

import (
	"cmp"
	"strconv"
	"strings"
)

// compareDeb compares two Debian or Ubuntu package versions the way dpkg does:
// https://www.debian.org/doc/debian-policy/ch-controlfields.html#version
func compareDeb(a, b string) int {
	ea, ua, ra := splitDeb(a)
	eb, ub, rb := splitDeb(b)
	return cmp.Or(cmp.Compare(ea, eb), compareDebPart(ua, ub), compareDebPart(ra, rb))
}

func splitDeb(v string) (epoch int, upstream, revision string) {
	epoch, v = splitEpoch(v)
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func splitEpoch(v string) (int, string) {
	v = strings.TrimSpace(v)
	if e, rest, ok := strings.Cut(v, ":"); ok {
		if n, err := strconv.Atoi(e); err == nil {
			return n, rest
		}
	}
	return 0, v
}

// wholeEpoch repairs a fixed version from Rocky Linux. Its published data keeps only the last digit of an epoch, so the fix
// for bind says 2:9.16.23-40 instead of 32:9.16.23-40, and every bind looks newer than that. The installed package has the
// real one, and it stays the same from one release to the next.
func wholeEpoch(installed, fixed string) string {
	have, _ := splitEpoch(installed)
	if listed, version := splitEpoch(fixed); have >= 10 && listed == have%10 {
		return strconv.Itoa(have) + ":" + version
	}
	return fixed
}

// debOrder ranks a character. A tilde sorts before the end of the version, and letters sort before everything else.
func debOrder(s string, i int) int {
	switch {
	case i >= len(s) || isDigit(s[i]):
		return 0
	case s[i] == '~':
		return -1
	case (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z'):
		return int(s[i])
	}
	return int(s[i]) + 256
}

func compareDebPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			if c := cmp.Compare(debOrder(a, i), debOrder(b, j)); c != 0 {
				return c
			}
			i++
			j++
		}
		// The loop above can step past the end of one of them.
		i, j = min(i, len(a)), min(j, len(b))
		x, y := digits(a[i:]), digits(b[j:])
		if c := compareNumbers(x, y); c != 0 {
			return c
		}
		i += len(x)
		j += len(y)
	}
	return 0
}

func digits(s string) string {
	n := 0
	for n < len(s) && isDigit(s[n]) {
		n++
	}
	return s[:n]
}

// compareNumbers compares whole numbers of any length.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// compareRPM compares two package versions of the Red Hat family the way rpm does:
// https://rpm.org/docs/latest/man/rpm-version.7
func compareRPM(a, b string) int {
	ea, a := splitEpoch(a)
	eb, b := splitEpoch(b)
	va, ra, _ := strings.Cut(a, "-")
	vb, rb, _ := strings.Cut(b, "-")
	return cmp.Or(cmp.Compare(ea, eb), compareRPMPart(va, vb), compareRPMPart(ra, rb))
}

func compareRPMPart(a, b string) int {
	separator := func(r rune) bool {
		return !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && r != '~' && r != '^'
	}
	letters := func(s string) string {
		n := 0
		for n < len(s) && ((s[n] >= 'a' && s[n] <= 'z') || (s[n] >= 'A' && s[n] <= 'Z')) {
			n++
		}
		return s[:n]
	}
	for a != "" || b != "" {
		a, b = strings.TrimLeftFunc(a, separator), strings.TrimLeftFunc(b, separator)
		if strings.HasPrefix(a, "~") || strings.HasPrefix(b, "~") {
			switch {
			case !strings.HasPrefix(a, "~"):
				return 1
			case !strings.HasPrefix(b, "~"):
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if strings.HasPrefix(a, "^") || strings.HasPrefix(b, "^") {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !strings.HasPrefix(a, "^"):
				return 1
			case !strings.HasPrefix(b, "^"):
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}
		if isDigit(a[0]) {
			x, y := digits(a), digits(b)
			if y == "" {
				return 1 // numbers are newer than letters
			}
			if c := compareNumbers(x, y); c != 0 {
				return c
			}
			a, b = a[len(x):], b[len(y):]
			continue
		}
		x, y := letters(a), letters(b)
		if y == "" {
			return -1
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
		a, b = a[len(x):], b[len(y):]
	}
	return cmp.Compare(min(len(a), 1), min(len(b), 1))
}
