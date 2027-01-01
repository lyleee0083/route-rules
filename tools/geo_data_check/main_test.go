package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/geo_data"
	"github.com/lyleee0083/route-rules/internal/policy"
)

func TestBuildUnion(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "build")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	selected := []*geodata.Selection{{Source: "GEOSITE:gfw", Action: "proxy", Items: map[geodata.Item]struct{}{{Kind: "domain_suffix", Value: "example.org"}: {}}}}
	write := func(action, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "route_upstream_"+action+"_source.json"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	empty := `{"version":5,"rules":[]}`
	valid := `{"version":5,"rules":[{"domain_suffix":["example.org"]}]}`
	write("direct", empty)
	write("proxy", valid)
	if err := checkBuild(root, 5, policy.Map{}, selected); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{empty, strings.Replace(valid, "example.org", "another.org", 1), strings.Replace(valid, "domain_suffix", "domain", 1)} {
		write("proxy", wrong)
		if checkBuild(root, 5, policy.Map{}, selected) == nil {
			t.Fatal("accepted stale aggregate")
		}
	}
	write("proxy", valid)
	write("direct", valid)
	if checkBuild(root, 5, policy.Map{}, selected) == nil {
		t.Fatal("unexpected direct contribution accepted")
	}
}

func TestReviewChanges(t *testing.T) {
	a := &geodata.Selection{Source: "GEOSITE:gfw", Action: "proxy", Raw: map[geodata.Item]struct{}{{Kind: "domain_suffix", Value: "example.org"}: {}}}
	b := &geodata.Selection{Source: "GEOSITE:cn", Action: "direct", Raw: map[geodata.Item]struct{}{{Kind: "domain", Value: "foo.example.org"}: {}}, Exclusions: map[string]int{"gfw": 0}}
	snapshot := func() baseline { return analyze([]*geodata.Selection{a, b}, new(strings.Builder)) }
	first := snapshot()
	if len(first.Coverage) != 1 || first.Coverage[0] != "GEOSITE:gfw -> GEOSITE:cn full" {
		t.Fatal(first)
	}
	a.Raw[geodata.Item{Kind: "domain_suffix", Value: "other.net"}] = struct{}{}
	if !reflect.DeepEqual(first, snapshot()) {
		t.Fatal("routine refresh changed review baseline")
	}
	b.Raw[geodata.Item{Kind: "domain", Value: "example.com"}] = struct{}{}
	next := snapshot()
	if len(next.Coverage) != 1 || next.Coverage[0] != "GEOSITE:gfw -> GEOSITE:cn partial" {
		t.Fatal(next)
	}
	b.Exclusions["gfw"] = 1
	if reflect.DeepEqual(next, snapshot()) {
		t.Fatal("missed newly active boundary")
	}
	b.BoundaryItems = []string{"gfw excluded domain foo.example.org"}
	before := snapshot()
	b.BoundaryItems = []string{"gfw excluded domain replacement.example.org"}
	if reflect.DeepEqual(before, snapshot()) {
		t.Fatal("missed same-size change to direct/proxy boundary")
	}
}

func TestProviderPortCoverage(t *testing.T) {
	root := t.TempDir()
	write := func(name, rules string) {
		t.Helper()
		path := filepath.Join(root, name+".json")
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`{"version":5,"rules":[`+rules+`]}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const ref = "URL:ports"
	p := policy.Map{Direct: []string{ref}, Downloads: map[string]string{ref: "Custom_Port_Direct.yaml"}, DirectPortRanges: []string{"1-52", "54-65535"}}
	write("aether_sailor/rules/custom_port_direct", `{"port_range":["1:65535"]},{"source_port":[53]}`)
	write("build/route_upstream_proxy_source", "")
	const target = "build/route_upstream_direct_source"
	const valid = `{"port_range":["1:52","54:65535"]},{"source_port":[53]}`
	write(target, valid)
	if err := checkBuild(root, 5, p, nil); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{
		strings.Replace(valid, "1:52", "1:53", 1),
		strings.Replace(valid, "65535", "65534", 1),
		strings.Replace(valid, "source_port", "port", 1),
		strings.Replace(valid, "[53]", "[99999]", 1),
		strings.Replace(valid, "1:52", "52:1", 1),
		valid + `,{"port":[0]}`,
	} {
		write(target, wrong)
		if checkBuild(root, 5, p, nil) == nil {
			t.Errorf("accepted %s", wrong)
		}
	}
}

func TestReadRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	dest := map[geodata.Item]struct{}{}
	var ports portCoverage
	read := func(body string) error {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return readRules(path, 5, dest, &ports, false)
	}
	if err := read(`{"version":5,"rules":[{"source_port":41641},{"port_range":"1:52"},{"domain_suffix":"example.org"}]}`); err != nil {
		t.Fatal(err)
	}
	if _, ok := dest[geodata.Item{Kind: "domain_suffix", Value: "example.org"}]; !ok || !ports.source[41641] || ports.destination[41641] || !ports.destination[52] || ports.source[52] || ports.destination[53] {
		t.Fatal("incorrect scalar matcher coverage")
	}
	for _, bad := range []string{
		`{"version":5}`, `{"version":5,"rules":null}`,
		`{"version":5,"rules":[{"domain":null}]}`, `{"version":5,"rules":[{"domain":[]}]}`,
		`{"version":5,"rules":[{"domain":["example.org",null]}]}`,
		`{"version":5,"rules":[{"domain":"example.org","port":123}]}`,
		`{"version":5,"rules":[{"ip_cidr":["192.0.2.1/24"]}]}`,
		`{"version":5,"rules":[{"ip_cidr":["2001:db8::/32"]}]}`,
	} {
		if read(bad) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
