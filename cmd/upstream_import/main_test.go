package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestImportRequiresRecordsDirectory(t *testing.T) {
	if err := importSources(5, "", "", "", ""); err == nil || !strings.Contains(err.Error(), "-records-dir") {
		t.Fatalf("expected a missing destination error, got %v", err)
	}
}

func TestCustomPortDirectExcludesPolicyPorts(t *testing.T) {
	destination := ruleset.NewSets()
	mapping, err := policy.Read("../../upstream/aether_sailor_policy_map.json")
	if err != nil {
		t.Fatal(err)
	}
	excluded, err := policy.DirectPortExclusions(mapping.DirectPortRanges)
	if err != nil {
		t.Fatal(err)
	}
	destination.Add("port_range", "1:65535")
	for _, v := range []string{"53", "80", "443", "3478", "19302"} {
		destination.Add("port", v)
	}
	destination.Add("source_port", "53")
	destination.Add("ip_cidr", "2001:db8::/32")
	destination.Add("ip_cidr", "192.0.2.0/24")
	filterForBuild(destination, "Custom_Port_Direct.yaml", excluded)
	if len(destination["source_port"]) != 1 || !reflect.DeepEqual(destination["ip_cidr"], map[string]struct{}{"192.0.2.0/24": {}}) {
		t.Fatalf("unexpected filtered matchers: %v", destination)
	}
	wantRanges := map[string]struct{}{
		"1:52":        {},
		"54:79":       {},
		"81:442":      {},
		"444:3477":    {},
		"3479:19301":  {},
		"19303:65535": {},
	}
	if !reflect.DeepEqual(destination["port_range"], wantRanges) {
		t.Fatalf("excluded port ranges = %#v, want %#v", destination["port_range"], wantRanges)
	}

	if len(destination["port"]) != 0 {
		t.Fatalf("explicit excluded ports were retained: %#v", destination["port"])
	}
}

func TestPartialDirectPortRanges(t *testing.T) {
	excluded, err := policy.DirectPortExclusions([]string{"1-52", "54-79"})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleset.NewSets()
	got.Add("port_range", "51:55")
	got.Add("port", "79")
	got.Add("port", "80")
	filterForBuild(got, "Custom_Port_Direct.yaml", excluded)
	want := ruleset.NewSets()
	want.Add("port_range", "51:52")
	want.Add("port_range", "54:55")
	want.Add("port", "79")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered ports = %v, want %v", got, want)
	}
}

func TestOtherRuleFilesKeepExplicitDestinationPorts(t *testing.T) {
	destination := ruleset.NewSets()
	for _, v := range []string{"53", "80", "443"} {
		destination.Add("port", v)
	}
	filterForBuild(destination, "Custom_Direct_Classical_IP.yaml", []string{"1:65535"})
	if len(destination["port"]) != 3 {
		t.Fatalf("unrelated direct ports = %#v, want 53, 80, and 443", destination["port"])
	}
}

func TestMihomoDomainText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte("Exact.Example.ORG\n+.Example.ORG.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := ruleset.NewSets()
	if err := addMihomoDomainText(path, got); err != nil {
		t.Fatal(err)
	}
	want := ruleset.NewSets()
	want.Add("domain", "exact.example.org")
	want.Add("domain_suffix", "example.org")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected matchers: %v", got)
	}
	for _, pattern := range []string{"", "\xff.example.org", ".example.org", "+..example.org", "DOMAIN-SUFFIX,example.org", "keyword:track", "regexp:foo$", "full:example.org"} {
		if err := os.WriteFile(path, []byte(pattern+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := addMihomoDomainText(path, ruleset.NewSets()); err == nil {
			t.Errorf("accepted %q", pattern)
		}
	}
}
