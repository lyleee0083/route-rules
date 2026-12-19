package domainmatch

import "testing"

func TestRegexSuffix(t *testing.T) {
	for pattern, want := range map[string]string{
		`example\.org$`:     "org",
		`^example\.org$`:    "example.org",
		`.*\.example\.org$`: "example.org",
		`^.*example\.org$`:  "org",
		`example\.org`:      "",
		`(?:abc|xyz)$`:      "",
	} {
		if got := RegexSuffix(pattern); got != want {
			t.Errorf("RegexSuffix(%q) = %q, want %q", pattern, got, want)
		}
	}
}
