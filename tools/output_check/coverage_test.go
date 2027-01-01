package main

import (
	"testing"

	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestPriorityAllowsExplicitProviderPorts(t *testing.T) {
	for _, port := range []string{"53", "80", "443", "3478", "19302"} {
		set := ruleset.NewSets()
		set["source_port"][port] = struct{}{}
		set["port"][port] = struct{}{}
		if err := checkPriority(map[string]ruleset.Sets{"upstream-direct-port": set}, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPriorityRequiresDisjointIPv4Sets(t *testing.T) {
	for _, tc := range []struct {
		higher, lower string
		overlap       bool
	}{
		{"192.0.2.7/32", "192.0.2.0/24", true},
		{"192.0.2.0/24", "192.0.2.7/32", true},
		{"192.0.2.0/24", "192.0.2.0/24", true},
		{"192.0.2.0/25", "192.0.2.128/25", false},
		{"255.255.255.255/32", "0.0.0.0/0", true},
	} {
		higher, lower := ruleset.NewSets(), ruleset.NewSets()
		higher["ip_cidr"][tc.higher] = struct{}{}
		lower["ip_cidr"][tc.lower] = struct{}{}
		err := checkPriority(map[string]ruleset.Sets{"custom-proxy-ip": higher, "upstream-direct-ip": lower}, nil)
		if (err != nil) != tc.overlap {
			t.Errorf("higher %s, lower %s: overlap=%v, err=%v", tc.higher, tc.lower, tc.overlap, err)
		}
	}
}

func TestIPv4OverlapAndUnionChecks(t *testing.T) {
	a := map[string]struct{}{"192.0.2.0/25": {}, "192.0.2.128/25": {}}
	b := map[string]struct{}{"192.0.2.0/24": {}}
	if !sameCIDRUnion(a, b) {
		t.Fatal("adjacent /25 prefixes must equal /24 union")
	}
	if !overlapsIPv4(map[string]struct{}{"192.0.2.0/24": {}}, map[string]struct{}{"192.0.2.42/32": {}}) {
		t.Fatal("missed nested /32 overlap")
	}
	if overlapsIPv4(map[string]struct{}{"192.0.2.0/25": {}}, map[string]struct{}{"192.0.2.128/25": {}}) {
		t.Fatal("false overlap on adjacent disjoint subnets")
	}
}

func TestPriorityPortIntersections(t *testing.T) {
	for _, tc := range []struct {
		highKind, highValue, lowKind, lowValue string
		overlap                                bool
	}{
		{"port", "123", "port_range", "81:442", true},
		{"port_range", "1:80", "port_range", "80:443", true},
		{"port_range", "443:65535", "port_range", "1000:2000", true},
		{"source_port", "41641", "source_port_range", "41641:65535", true},
		{"source_port_range", "53:80", "source_port_range", "1:54", true},
		{"source_port_range", "1:65535", "source_port", "65535", true},
		{"port_range", "1:52", "port_range", "53:80", false},
		{"port", "123", "source_port_range", "1:65535", false},
		{"source_port_range", "1:65535", "port_range", "1:65535", false},
	} {
		higher, lower := ruleset.NewSets(), ruleset.NewSets()
		higher.Add(tc.highKind, tc.highValue)
		lower.Add(tc.lowKind, tc.lowValue)
		sets := map[string]ruleset.Sets{"custom-direct-port": higher, "upstream-direct-port": lower}
		if err := checkPriority(sets, nil); (err != nil) != tc.overlap {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
