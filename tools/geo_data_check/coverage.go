package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/lyleee0083/route-rules/internal/geo_data"
)

type baseline struct {
	DirectProxy []string `json:"direct_proxy_boundaries"`
	Boundaries  []string `json:"boundaries"`
	Selectors   []string `json:"selectors"`
	Coverage    []string `json:"coverage"`
}

func analyze(selected []*geodata.Selection, report *strings.Builder) baseline {
	var result baseline
	report.WriteString("\n## Policy selections\n\n| Selector | Action | Effective matchers | SHA-256 |\n|---|---|---:|---|\n")
	for _, s := range selected {
		seen := map[string]bool{}
		var kinds []string
		for item := range s.Raw {
			if !seen[item.Kind] {
				kinds = append(kinds, item.Kind)
				seen[item.Kind] = true
			}
		}
		slices.Sort(kinds)
		result.Selectors = append(result.Selectors, s.Source+" "+s.Action+" "+strings.Join(kinds, ","))
		fmt.Fprintf(report, "| %s | %s | %d | %s |\n", s.Source, s.Action, s.Count, s.SHA256)
	}
	report.WriteString("\n## Fixed GeoSite boundaries\n\nCounts use each selection before subtraction. The same row can be covered by several exclusions.\n\n| Selector | Excluded selector | Removed | Proxy items still covered by direct |\n|---|---|---:|---:|\n")
	for _, s := range selected {
		for _, row := range s.BoundaryItems {
			result.DirectProxy = append(result.DirectProxy, s.Source+" - "+row)
		}
		for _, child := range slices.Sorted(maps.Keys(s.Exclusions)) {
			count := s.Exclusions[child]
			status := "active"
			if count == 0 {
				status = "inactive"
			}
			result.Boundaries = append(result.Boundaries, s.Source+" - "+child+" "+status)
			fmt.Fprintf(report, "| %s | %s | %d | %d |\n", s.Source, child, count, s.Remaining[child])
		}
	}
	report.WriteString("\n## Proven coverage within the DAT selections\n\nEach count measures matchers in the second selection covered by a single matcher in the first. A missing row means no coverage was proven. Runtime priority still applies to partial intersections.\n\n| Covering selection | Covered selection | Covered / total | Actions |\n|---|---|---:|---|\n")
	for _, a := range selected {
		idx := geodata.BuildIndex(a.Raw)
		for _, b := range selected {
			if a == b || strings.HasPrefix(a.Source, "GEOIP:") != strings.HasPrefix(b.Source, "GEOIP:") {
				continue
			}
			count := 0
			for item := range b.Raw {
				if idx.Covers(item) {
					count++
				}
			}
			if count == 0 {
				continue
			}
			status := "partial"
			if count == len(b.Raw) {
				status = "full"
			}
			result.Coverage = append(result.Coverage, a.Source+" -> "+b.Source+" "+status)
			fmt.Fprintf(report, "| %s | %s | %d / %d | %s / %s |\n", a.Source, b.Source, count, len(b.Raw), a.Action, b.Action)
		}
	}
	slices.Sort(result.DirectProxy)
	return result
}
