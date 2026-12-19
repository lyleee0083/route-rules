package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/lyleee0083/route-rules/internal/geodata"
	"github.com/lyleee0083/route-rules/internal/recordpath"
)

func main() {
	baselinePath := flag.String("baseline", "upstream/geodata-manifest.json", "Accepted policy and coverage")
	reportPath := flag.String("report", "work/geodata-review.md", "Markdown review report")
	init := flag.Bool("init-baseline", false, "Accept reviewed relationships after checking the records")
	flag.Parse()
	var report strings.Builder
	report.WriteString("# Loyalsoldier GeoSite and GeoIP review\n\n")
	err := run(*baselinePath, *init, &report)
	if err != nil {
		fmt.Fprintf(&report, "\nReview failed. %v\n", err)
	} else {
		report.WriteString("\nReview passed.\n")
	}
	if e := os.MkdirAll(filepath.Dir(*reportPath), 0755); e != nil {
		err = errors.Join(err, e)
	} else {
		err = errors.Join(err, os.WriteFile(*reportPath, []byte(report.String()), 0644))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "geodata-check:", err)
		os.Exit(1)
	}
}

func run(path string, init bool, report *strings.Builder) error {
	p, err := geodata.ReadPolicy("upstream/aethersailor-policy-map.json")
	if err != nil {
		return err
	}
	d, err := geodata.Load("upstream/data/loyalsoldier", p)
	if err != nil {
		return err
	}
	fmt.Fprintf(report, "Release %s contains %d GeoSite and %d GeoIP categories.\n", d.Release.Tag, d.Categories["geosite"], d.Categories["geoip"])
	if err := d.CheckRecords("upstream/records/loyalsoldier"); err != nil {
		return err
	}
	if err := checkBuild("upstream/records", p, d.Selections); err != nil {
		return err
	}
	current := analyze(d.Selections, report)
	fmt.Printf("Verified release %s, %d selectors, %d boundaries and %d directional coverage relationships.\n", d.Release.Tag, len(current.Selectors), len(current.Boundaries), len(current.Coverage))
	encoded, err := json.MarshalIndent(current, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if init {
		return os.WriteFile(path, encoded, 0644)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(old, encoded) {
		var previous baseline
		if err := json.Unmarshal(old, &previous); err != nil {
			return err
		}
		report.WriteString("\n## Changes since acceptance\n\n")
		diff(report, previous.DirectProxy, current.DirectProxy)
		diff(report, previous.Selectors, current.Selectors)
		diff(report, previous.Boundaries, current.Boundaries)
		diff(report, previous.Coverage, current.Coverage)
		return errors.New("Geo policy or coverage differs from the accepted baseline")
	}
	return nil
}

func diff(report *strings.Builder, before, after []string) {
	for _, row := range before {
		if !slices.Contains(after, row) {
			fmt.Fprintf(report, "- Removed `%s`\n", row)
		}
	}
	for _, row := range after {
		if !slices.Contains(before, row) {
			fmt.Fprintf(report, "- Added `%s`\n", row)
		}
	}
}

// Reconstruct both pre-priority domain/IP unions independently from the DAT
// selections and the six normalized provider records. Ports have no Geo input.
func checkBuild(dir string, p geodata.Policy, selected []*geodata.Selection) error {
	for _, group := range []struct {
		action string
		refs   []string
	}{{"direct", p.Direct}, {"proxy", p.Proxy}} {
		want := map[geodata.Item]struct{}{}
		for _, ref := range group.refs {
			if !strings.HasPrefix(ref, "URL:") {
				continue
			}
			name := recordpath.ForSource(p.Downloads[ref])
			if err := readRules(filepath.Join(dir, "aethersailor", "rules", name), want, true); err != nil {
				return err
			}
		}
		for _, s := range selected {
			if s.Action == group.action && len(s.Remaining) == 0 {
				maps.Copy(want, s.Items)
			}
		}
		idx := geodata.BuildIndex(maps.Clone(want))
		for _, s := range selected {
			if s.Action != group.action || len(s.Remaining) == 0 {
				continue
			}
			for item := range s.Items {
				if !idx.Covers(item) {
					want[item] = struct{}{}
				}
			}
		}
		got := map[geodata.Item]struct{}{}
		path := filepath.Join(dir, "build", "route-upstream-"+group.action+"-source.json")
		if err := readRules(path, got, false); err != nil {
			return err
		}
		if !maps.Equal(want, got) {
			return fmt.Errorf("%s domain/IP matchers differ from the mapped source union (expected %d, got %d)", path, len(want), len(got))
		}
	}
	return nil
}

func readRules(path string, dest map[geodata.Item]struct{}, provider bool) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var source struct {
		Version int                          `json:"version"`
		Rules   []map[string]json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(b, &source); err != nil {
		return err
	}
	if source.Version != 2 {
		return fmt.Errorf("%s: invalid version", path)
	}
	for _, rule := range source.Rules {
		if len(rule) != 1 {
			return fmt.Errorf("%s: expected one matcher kind per rule", path)
		}
		for kind, raw := range rule {
			switch kind {
			case "port", "port_range", "source_port", "source_port_range":
				continue
			case "ip_cidr", "domain", "domain_suffix", "domain_keyword", "domain_regex":
			default:
				return fmt.Errorf("%s: unknown matcher kind %q", path, kind)
			}
			var values []string
			if err := json.Unmarshal(raw, &values); err != nil {
				return err
			}
			for _, v := range values {
				if kind == "ip_cidr" {
					prefix, err := netip.ParsePrefix(v)
					if err != nil {
						return err
					}
					if provider && prefix.Addr().Is6() {
						continue
					}
				}
				if kind == "domain_regex" {
					if _, err := regexp.Compile(v); err != nil {
						return err
					}
				}
				dest[geodata.Item{Kind: kind, Value: v}] = struct{}{}
			}
		}
	}
	return nil
}
