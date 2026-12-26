package ruleset

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
)

func TestWriteSets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	s := NewSets()
	read := func() []Rule {
		t.Helper()
		if err := s.Write(path); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Decode(data, GeneratedVersion)
		if err != nil {
			t.Fatal(err)
		}
		return doc.Rules
	}
	if rules := read(); rules == nil || len(rules) != 0 {
		t.Fatal("missing explicit empty array")
	}
	kinds := policy.MatcherTypes()
	other := NewSets()
	for _, k := range kinds {
		s.Add(k, "10")
		other.Add(k, "10")
		other.Add(k, "2")
	}
	s.Merge(other)
	rules := read()
	if len(rules) != len(kinds) || s.Count() != 2*len(kinds) {
		t.Fatalf("unexpected group size: %v", rules)
	}
	for i, r := range rules {
		k, values, err := r.Matcher()
		want := []string{"10", "2"}
		if k == "port" || k == "source_port" {
			slices.Reverse(want)
		}
		if err != nil || k != kinds[i] || !slices.Equal(values, want) {
			t.Errorf("rule %d: %s %v %v", i, k, values, err)
		}
	}
	for _, value := range []string{"0", "65536", "invalid"} {
		s.Add("port", value)
		if s.Write(path) == nil {
			t.Errorf("accepted invalid port %s", value)
		}
		delete(s["port"], value)
	}
}

func TestCoverageBoundaries(t *testing.T) {
	s := NewSets()
	s.Add("domain_suffix", "example.org")
	s.Add("domain_keyword", "track.")
	s.Add("domain_regex", "^special[0-9]+$")
	s.Add("source_port_range", "10:20")
	for _, tc := range []struct {
		kind, value string
		want        bool
	}{
		{"domain", "sub.example.org", true}, {"domain", "notexample.org", false},
		{"domain", "special12", true}, {"domain_suffix", "special12", false},
		{"domain", "track.example", true}, {"domain", "tracking.example", false},
		{"port", "10", false}, {"source_port", "10", true}, {"source_port", "20", true}, {"source_port", "21", false},
	} {
		if s.Covers(tc.kind, tc.value) != tc.want {
			t.Errorf("wrong coverage for %v", tc)
		}
	}
}
