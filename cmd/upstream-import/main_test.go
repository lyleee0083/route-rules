package main

import (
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
