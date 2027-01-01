package ruleset

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
)

func TestWriteSets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	s := NewSets()
	read := func() []Rule {
		t.Helper()
		if err := s.Write(path, 5); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Decode(data, 5)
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
		if s.Write(path, 5) == nil {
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

func TestCompactPreservesDomainBoundaries(t *testing.T) {
	s := NewSets()
	s.Add("domain_suffix", "example.org")
	s.Add("domain_regex", `example\.org$`)
	s.Add("domain_regex", `^www\.example\.org$`)
	s.Add("domain_keyword", "track.")
	s.Add("domain_keyword", "ad.track.")
	s.Add("domain_suffix", "track.net")
	s.Add("domain", "tracking.net")
	s.Add("domain", "notexample.org")
	s.Add("ip_cidr", "0.0.0.0/0")
	s.Add("ip_cidr", "255.255.255.255/32")
	for range 2 {
		s.Compact()
		if s.Count() != 5 {
			t.Fatalf("unexpected compacted sets: %v", s)
		}
		for k, v := range map[string]string{
			"domain_suffix": "example.org", "domain_regex": `example\.org$`,
			"domain_keyword": "track.", "domain": "tracking.net", "ip_cidr": "0.0.0.0/0",
		} {
			if _, ok := s[k][v]; !ok {
				t.Errorf("missing %s %q", k, v)
			}
		}
	}
}

func TestExcludePrefixes(t *testing.T) {
	s, higher := NewSets(), NewSets()
	for _, raw := range []string{"192.0.2.0/26", "192.0.2.64/26", "192.0.2.128/25", "192.0.2.192/26"} {
		s.Add("ip_cidr", raw)
	}
	for _, raw := range []string{
		"192.0.1.255/32", "192.0.2.0/25", "192.0.2.1/32", "192.0.2.128/32",
		"192.0.2.160/27", "192.0.2.255/32", "192.0.3.0/24",
	} {
		higher.Add("ip_cidr", raw)
	}
	before := maps.Clone(higher["ip_cidr"])
	s.ExcludePrefixes(higher)
	if !maps.Equal(before, higher["ip_cidr"]) {
		t.Fatal("changed the higher-priority group")
	}
	for i := range 256 {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		matches := 0
		for raw := range s["ip_cidr"] {
			if netip.MustParsePrefix(raw).Contains(ip) {
				matches++
			}
		}
		want := i > 128 && i < 255 && (i < 160 || i >= 192)
		if matches > 1 || (matches == 1) != want {
			t.Fatalf("%s matched %d times, want coverage %v", ip, matches, want)
		}
	}
}

func TestExcludeIPv4Extremes(t *testing.T) {
	s, higher := NewSets(), NewSets()
	s.Add("ip_cidr", "0.0.0.0/0")
	higher.Add("ip_cidr", "0.0.0.0/32")
	higher.Add("ip_cidr", "255.255.255.255/32")
	s.ExcludePrefixes(higher)
	var count uint64
	for raw := range s["ip_cidr"] {
		p := netip.MustParsePrefix(raw)
		if p.Contains(netip.IPv4Unspecified()) || p.Contains(netip.MustParseAddr("255.255.255.255")) {
			t.Fatalf("retained an excluded address in %s", raw)
		}
		count += 1 << (32 - p.Bits())
	}
	if count != 1<<32-2 {
		t.Fatalf("retained %d addresses", count)
	}
	higher.Add("ip_cidr", "0.0.0.0/0")
	s.ExcludePrefixes(higher)
	if s.Count() != 0 {
		t.Fatal("a /0 must cover every candidate")
	}
}

func TestPortSubtractionPreservesCoverage(t *testing.T) {
	s, higher := NewSets(), NewSets()
	for _, kind := range []string{"port", "source_port"} {
		for _, span := range []string{"1:200", "180:500", "501:600", "601:65535", "1:2"} {
			s.Add(kind+"_range", span)
		}
		s.Add(kind, "123")
	}
	higher.Add("port", "1")
	higher.Add("port", "65535")
	higher.Add("port_range", "90:130")
	higher.Add("port_range", "100:333")
	higher.Add("port_range", "400:500")
	higher.Add("source_port", "123")
	s.ExcludePorts("port", higher)
	s.ExcludePorts("source_port", higher)
	s.Compact()
	if s.Count() != 5 {
		t.Fatalf("expected three destination ranges and two source ranges: %v", s)
	}
	for n := 1; n <= 65535; n++ {
		value := strconv.Itoa(n)
		want := n != 1 && n != 65535 && (n < 90 || n > 333) && (n < 400 || n > 500)
		if s.Covers("port", value) != want || s.Covers("source_port", value) != (n != 123) {
			t.Fatalf("unexpected coverage at port %d", n)
		}
	}
}

func TestPortableDomainMatchers(t *testing.T) {
	for kind, values := range map[string][]string{
		"domain":         {"#.example", "+.example", "ab,cd"},
		"domain_suffix":  {"a+b.example", "ab,cd"},
		"domain_keyword": {"a,b", "a\u2028b"},
		"domain_regex":   {"a, b", "a\u00a0,b", "a\nb", "a\x00b", "a\ufeffb"},
	} {
		for _, value := range values {
			if _, err := Normalize(kind, value); err == nil {
				t.Errorf("accepted %s %q", kind, value)
			}
		}
	}
	for kind, value := range map[string]string{
		"domain": "_service.example", "domain_keyword": "a+b", "domain_regex": "^[a-z]{1,3}$",
	} {
		if got, err := Normalize(kind, " "+value+" "); err != nil || got != value {
			t.Errorf("%s: got %q, %v", kind, got, err)
		}
	}
}
