package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCustomPortDirectExcludesPolicyPorts(t *testing.T) {
	destination := newSets()
	excluded := customPortDirectExcludedPorts("Custom_Port_Direct.yaml")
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
	excluded := customPortDirectExcludedPorts("Custom_Direct_Classical_IP.yaml")
	if err := addPortValue(destination, "port", "53,80,443", excluded); err != nil {
		t.Fatal(err)
	}
	if len(destination["port"]) != 3 {
		t.Fatalf("unrelated direct ports = %#v, want 53, 80, and 443", destination["port"])
	}
}

func TestExplicitDomainKindsPreservePunctuation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	data := "DOMAIN-KEYWORD,.track.\nDOMAIN-REGEX,.*[0-9]{1,3}$\n+.example.org\nregexp:foo{1,2}$\n"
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
}
