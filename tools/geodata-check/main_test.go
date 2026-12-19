package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/geodata"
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
		if err := os.WriteFile(filepath.Join(dir, "route-upstream-"+action+"-source.json"), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	empty := `{"version":2,"rules":[]}`
	valid := `{"version":2,"rules":[{"domain_suffix":["example.org"]}]}`
	write("direct", empty)
	write("proxy", valid)
	if err := checkBuild(root, geodata.Policy{}, selected); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{empty, strings.Replace(valid, "example.org", "another.org", 1), strings.Replace(valid, "domain_suffix", "domain", 1)} {
		write("proxy", wrong)
		if checkBuild(root, geodata.Policy{}, selected) == nil {
			t.Fatal("accepted stale aggregate")
		}
	}
	write("proxy", valid)
	write("direct", valid)
	if checkBuild(root, geodata.Policy{}, selected) == nil {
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
