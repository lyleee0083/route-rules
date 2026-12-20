package main

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lyleee0083/route-rules/internal/geodata"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/recordpath"
	"github.com/lyleee0083/route-rules/internal/ruleset"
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
	p, err := policy.Read("upstream/aethersailor-policy-map.json")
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
		if err := jsonv2.Unmarshal(old, &previous, jsonv2.RejectUnknownMembers(true)); err != nil {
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

// Replay provider ports separately from the Geo domain and IP index.
type portCoverage struct {
	source, destination [65536]bool
}

func (p *portCoverage) add(kind string, values []string) error {
	ports := &p.destination
	if strings.HasPrefix(kind, "source_") {
		ports = &p.source
	}
	for _, value := range values {
		if strings.HasSuffix(kind, "_range") {
			if err := addRange(ports, value, ":"); err != nil {
				return err
			}
			continue
		}
		n, err := strconv.ParseUint(value, 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("invalid port %q", value)
		}
		ports[n] = true
	}
	return nil
}

func addRange(ports *[65536]bool, pair, sep string) error {
	a, b, _ := strings.Cut(pair, sep)
	lo, e1 := strconv.ParseUint(a, 10, 16)
	hi, e2 := strconv.ParseUint(b, 10, 16)
	if e1 != nil || e2 != nil || lo == 0 || hi < lo {
		return fmt.Errorf("invalid port range %q", pair)
	}
	for n := lo; n <= hi; n++ {
		ports[n] = true
	}
	return nil
}

func checkBuild(dir string, p policy.Map, selected []*geodata.Selection) error {
	for _, group := range []struct {
		action string
		refs   []string
	}{{"direct", p.Direct}, {"proxy", p.Proxy}} {
		want := map[geodata.Item]struct{}{}
		var wantPorts, gotPorts portCoverage
		for _, ref := range group.refs {
			if !strings.HasPrefix(ref, "URL:") {
				continue
			}
			name := recordpath.ForSource(p.Downloads[ref])
			var ports portCoverage
			if err := readRules(filepath.Join(dir, "aethersailor", "rules", name), want, &ports, true); err != nil {
				return err
			}
			if name == "custom-port-direct.json" {
				// Apply the fixed port map independently of the importer's range splitting.
				var allowed [65536]bool
				for _, pair := range p.DirectPortRanges {
					if err := addRange(&allowed, pair, "-"); err != nil {
						return err
					}
				}
				for n := range allowed {
					ports.destination[n] = ports.destination[n] && allowed[n]
				}
			}
			for n := range ports.source {
				wantPorts.source[n] = wantPorts.source[n] || ports.source[n]
				wantPorts.destination[n] = wantPorts.destination[n] || ports.destination[n]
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
		if err := readRules(path, got, &gotPorts, false); err != nil {
			return err
		}
		for n := range wantPorts.source {
			if wantPorts.source[n] != gotPorts.source[n] {
				return fmt.Errorf("%s: source port %d differs from provider rules", path, n)
			}
			if wantPorts.destination[n] != gotPorts.destination[n] {
				return fmt.Errorf("%s: destination port %d differs from provider rules", path, n)
			}
		}
		if !maps.Equal(want, got) {
			return fmt.Errorf("%s domain/IP matchers differ from the mapped source union (expected %d, got %d)", path, len(want), len(got))
		}
	}
	return nil
}

func readRules(path string, dest map[geodata.Item]struct{}, ports *portCoverage, provider bool) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	source, err := ruleset.Decode(b)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if source.Version != 2 {
		return fmt.Errorf("%s: invalid version", path)
	}
	for i, rule := range source.Rules {
		kind, values, err := rule.Matcher()
		if err != nil {
			return fmt.Errorf("%s: rule %d: %w", path, i, err)
		}
		switch kind {
		case "port", "port_range", "source_port", "source_port_range":
			if err := ports.add(kind, values); err != nil {
				return fmt.Errorf("%s: %s: %w", path, kind, err)
			}
			continue
		case "ip_cidr", "domain", "domain_suffix", "domain_keyword", "domain_regex":
		default:
			return fmt.Errorf("%s: unknown matcher kind %q", path, kind)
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
	return nil
}
