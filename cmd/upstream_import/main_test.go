package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/record_path"
)

func TestCustomPortDirectExcludesPolicyPorts(t *testing.T) {
	destination := newSets()
	mapping, err := policy.Read("../../upstream/aether_sailor_policy_map.json")
	if err != nil {
		t.Fatal(err)
	}
	excluded, err := policy.DirectPortExclusions(mapping.DirectPortRanges)
	if err != nil {
		t.Fatal(err)
	}
	if err := addPortValue(destination, "port", "1-65535", excluded); err != nil {
		t.Fatal(err)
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

	for _, port := range []string{"53", "80", "443", "3478", "19302"} {
		if err := addPortValue(destination, "port", port, excluded); err != nil {
			t.Fatal(err)
		}
	}
	if len(destination["port"]) != 0 {
		t.Fatalf("explicit excluded ports were retained: %#v", destination["port"])
	}
}

func TestOtherRuleFilesKeepExplicitDestinationPorts(t *testing.T) {
	destination := newSets()
	if err := addPortValue(destination, "port", "53,80,443", nil); err != nil {
		t.Fatal(err)
	}
	if len(destination["port"]) != 3 {
		t.Fatalf("unrelated direct ports = %#v, want 53, 80, and 443", destination["port"])
	}
}

func TestExplicitDomainKindsPreservePunctuation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	data := "DOMAIN-KEYWORD,.Track.\nDOMAIN-REGEX,.*[0-9]{1,3}$\n+.Example.ORG.\nregexp:foo{1,2}$\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	got := newSets()
	if err := addMihomoDomainText(path, got); err != nil {
		t.Fatal(err)
	}
	want := newSets()
	want.add("domain_keyword", ".track.")
	want.add("domain_regex", ".*[0-9]{1,3}$")
	want.add("domain_regex", "foo{1,2}$")
	want.add("domain_suffix", "example.org")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected matcher conversion: %v", got)
	}

	yamlPath := filepath.Join(t.TempDir(), "rules.yaml")
	yamlData := "payload:\n  - DOMAIN,Example.COM.\n  - DOMAIN-SUFFIX,+.Sub.Example.ORG.\n  - DOMAIN-KEYWORD,.Track.\n  - DOMAIN-REGEX,^host[0-9]{1,3}\\.example\\.org$\n"
	if err := os.WriteFile(yamlPath, []byte(yamlData), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlGot := newSets()
	if err := addClassicalYAML(yamlPath, yamlGot, nil, false); err != nil {
		t.Fatal(err)
	}
	yamlWant := newSets()
	yamlWant.add("domain", "example.com")
	yamlWant.add("domain_suffix", "sub.example.org")
	yamlWant.add("domain_keyword", ".track.")
	yamlWant.add("domain_regex", `^host[0-9]{1,3}\.example\.org$`)
	if !reflect.DeepEqual(yamlGot, yamlWant) {
		t.Fatalf("unexpected classical YAML conversion: %v", yamlGot)
	}

	for _, bad := range []string{
		"payload:\n  - DOMAIN-SUFFIX,.example.org\n",
		"payload:\n  - DOMAIN-SUFFIX,+..example.org\n",
		"# missing payload\n",
		"payload:\n",
		"  - DOMAIN,example.org\n",
		"payload:\n  - DOMAIN,example.org\npayload:\n  - DOMAIN,extra.org\n",
		"payload:\n  -DOMAIN,example.org\n",
		"payload:\n  - 'DOMAIN,example.org\n",
		"payload:\n  - DOMAIN,\n",
		"payload:\n  - DOMAIN-SUFFIX,.\n",
		"payload:\n  - DOMAIN-SUFFIX,..example.org\n",
		"payload:\n  - DOMAIN-REGEX,[\n",
		"payload:\n  - DOMAIN-REGEX,^foo$,no-resolve\n",
	} {
		if err := os.WriteFile(yamlPath, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := addClassicalYAML(yamlPath, newSets(), nil, false); err == nil {
			t.Fatalf("accepted malformed classical YAML %q", bad)
		}
	}
}

func TestCommittedClassicalYAMLRecords(t *testing.T) {
	for _, name := range []string{
		"Custom_Direct_Classical_IP.yaml",
		"Custom_Port_Direct.yaml",
		"Custom_Proxy_Classical_IP.yaml",
		"Steam_CDN_Classical.yaml",
	} {
		got := newSets()
		source := filepath.Join("..", "..", "upstream", "data", "aether_sailor", "rule", recordpath.PayloadSnapshotName(name))
		if err := addClassicalYAML(source, got, nil, true); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out := filepath.Join(t.TempDir(), recordpath.ForSource(name))
		if err := writeRuleSet(out, got); err != nil {
			t.Fatal(err)
		}
		gotBytes, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		wantPath := filepath.Join("..", "..", "upstream", "records", "aether_sailor", "rules", recordpath.ForSource(name))
		wantBytes, err := os.ReadFile(wantPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotBytes) != string(wantBytes) {
			t.Fatalf("%s output differs from committed record", name)
		}
	}
}

func TestMihomoDomainRejectsSubdomainOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	for _, pattern := range []string{".example.org", "DOMAIN-SUFFIX,.example.org", "DOMAIN-SUFFIX,+..example.org"} {
		if err := os.WriteFile(path, []byte(pattern+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := addMihomoDomainText(path, newSets()); err == nil {
			t.Fatalf("accepted %q", pattern)
		}
	}
}
