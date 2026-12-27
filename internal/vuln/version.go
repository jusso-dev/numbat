package vuln

import (
	"encoding/json"
	"strconv"
	"strings"
)

// CompareVersions compares two software or OS build version strings part by part.
// Returns -1 if a < b, 0 if a == b, and 1 if a > b.
func CompareVersions(a, b string) int { return compare(splitVersionTokens(a), splitVersionTokens(b)) }

// Test releases come before the release they lead to. A missing part counts as zero, so these are below it.
var testReleases = map[string]int{"dev": -5, "nightly": -5, "snapshot": -5, "alpha": -4, "preview": -3, "beta": -2, "rc": -1}

// splitVersionTokens turns a version into numbers. It understands the forms that desktop and server software uses:
// a leading v, a patch letter such as OpenSSL 1.1.1w, and test releases such as 3.0.0-rc1. Other words are ignored,
// because they name a build and say nothing about its age.
func splitVersionTokens(v string) []int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v"))
	if epoch, rest, ok := strings.Cut(v, ":"); ok && isDigits(epoch) {
		v = rest // Debian and Red Hat put an epoch in front, which is not part of the vendor's version
	}
	var out []int
	for i := 0; i < len(v); {
		start := i
		switch {
		case isDigit(v[i]):
			for i < len(v) && isDigit(v[i]) {
				i++
			}
			if n, err := strconv.Atoi(v[start:i]); err == nil {
				out = append(out, n)
			}
		case isLetter(v[i]):
			for i < len(v) && isLetter(v[i]) {
				i++
			}
			word := v[start:i]
			if n, ok := testReleases[word]; ok && len(out) > 0 {
				out = append(out, n)
			} else if start > 0 && isDigit(v[start-1]) && (i == len(v) || !isDigit(v[i])) {
				if len(word) == 1 {
					out = append(out, int(word[0]-'a')+1)
				} else if len(word) == 2 && word[0] == 'z' {
					out = append(out, 26+int(word[1]-'a')+1) // OpenSSL 1.0.2 went past z, to 1.0.2zk
				}
			}
		default:
			i++
		}
	}
	return out
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' }

func isDigits(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
}

func mustJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(raw)
}
