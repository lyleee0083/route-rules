package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/ad_block"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func checkPriority(sets map[string]ruleset.Sets, layers adblock.Layers) error {
	order := policy.ActionGroups()
	for _, family := range policy.Families() {
		for i, group := range order {
			tag := group + "-" + family.Name
			for _, earlier := range order[:i] {
				higher := earlier + "-" + family.Name
				if family.Name == "ip" {
					if overlapsIPv4(sets[tag]["ip_cidr"], sets[higher]["ip_cidr"]) {
						return fmt.Errorf("%s contains IP addresses already matched by %s", tag, higher)
					}
					continue
				}
				if higher == "upstream-reject-domain" && len(layers) > 0 {
					for kind, values := range sets[tag] {
						for value := range values {
							if layers.Covers(kind, value) {
								return fmt.Errorf("%s contains %s covered by %s", tag, kind, higher)
							}
						}
					}
					continue
				}
				if kind, value, found := firstConflict(sets[tag], sets[higher]); found {
					return fmt.Errorf("%s matcher %s=%q conflicts with %s", tag, kind, value, higher)
				}
			}
		}
	}
	return nil
}

// Even partial overlap is invalid after priority clipping. Keep source and
// destination ports independent when testing a range against earlier rules.
func conflictsWithHigher(kind, value string, higher ruleset.Sets) bool {
	if kind != "port_range" && kind != "source_port_range" {
		return higher.Covers(kind, value)
	}
	start, end, valid := ruleset.ParsePortRange(value)
	if !valid {
		return false
	}
	base := strings.TrimSuffix(kind, "_range")
	for raw := range higher[base] {
		port, err := strconv.Atoi(raw)
		if err == nil && start <= port && port <= end {
			return true
		}
	}
	for raw := range higher[kind] {
		low, high, valid := ruleset.ParsePortRange(raw)
		if valid && start <= high && low <= end {
			return true
		}
	}
	return false
}

func firstConflict(lower, higher ruleset.Sets) (string, string, bool) {
	for kind, values := range lower {
		for value := range values {
			if conflictsWithHigher(kind, value, higher) {
				return kind, value, true
			}
		}
	}
	return "", "", false
}

func sameMatchersExceptCIDR(left, right ruleset.Sets) bool {
	for _, kind := range policy.MatcherTypes() {
		if kind != "ip_cidr" && !maps.Equal(left[kind], right[kind]) {
			return false
		}
	}
	return true
}

type ipRange struct{ start, end uint64 }

func sameCIDRUnion(left, right map[string]struct{}) bool {
	return slices.Equal(cidrRanges(left), cidrRanges(right))
}

// Clipping must remove all shared addresses, including a higher-priority
// host or subnet nested inside a broader lower-priority prefix.
func overlapsIPv4(left, right map[string]struct{}) bool {
	if len(left) == 0 || len(right) == 0 {
		return false
	}
	a, b := cidrRanges(left), cidrRanges(right)
	for len(a) > 0 && len(b) > 0 {
		switch {
		case a[0].end < b[0].start:
			a = a[1:]
		case b[0].end < a[0].start:
			b = b[1:]
		default:
			return true
		}
	}
	return false
}

func cidrRanges(values map[string]struct{}) []ipRange {
	ranges := make([]ipRange, 0, len(values))
	for raw := range values {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() {
			return nil
		}
		prefix = prefix.Masked()
		addrBytes := prefix.Addr().As4()
		var start uint64
		for _, b := range addrBytes {
			start = start<<8 | uint64(b)
		}
		size := uint64(1) << uint(32-prefix.Bits())
		ranges = append(ranges, ipRange{start: start, end: start + size - 1})
	}
	slices.SortFunc(ranges, func(a, b ipRange) int { return cmp.Compare(a.start, b.start) })
	merged := make([]ipRange, 0, len(ranges))
	for _, current := range ranges {
		if len(merged) == 0 || current.start > merged[len(merged)-1].end+1 {
			merged = append(merged, current)
			continue
		}
		if current.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = current.end
		}
	}
	return merged
}
