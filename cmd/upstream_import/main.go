package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/lyleee0083/route-rules/internal/geo_data"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/provider"
	"github.com/lyleee0083/route-rules/internal/record_path"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func main() {
	dataDir := flag.String("data-dir", "work/upstream", "Directory containing downloaded upstream data")
	policyPath := flag.String("policy", "upstream/aether_sailor_policy_map.json", "Fixed action mapping")
	geoDir := flag.String("geo-dir", "upstream/data/loyal_soldier", "Verified release metadata and DAT files")
	recordsDir := flag.String("records-dir", "", "Required destination for normalized provider and build records")
	compiler := flag.String("sing-box", "work/sing_box/sing_box", "Verified sing-box compiler")
	flag.Parse()

	version, err := ruleset.CompilerVersion(*compiler)
	if err == nil {
		err = importSources(version, *dataDir, *policyPath, *geoDir, *recordsDir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "upstream-import:", err)
		os.Exit(1)
	}
}

func importSources(version int, dataDir, policyPath, geoDir, recordsDir string) error {
	if strings.TrimSpace(recordsDir) == "" {
		return errors.New("supply -records-dir for the complete import")
	}

	mapping, err := policy.Read(policyPath)
	if err != nil {
		return err
	}
	geo, err := geodata.Load(geoDir, mapping)
	if err != nil {
		return err
	}
	excludedPorts, err := policy.DirectPortExclusions(mapping.DirectPortRanges)
	if err != nil {
		return err
	}
	if err := geo.WriteRecords(filepath.Join(recordsDir, "loyal_soldier")); err != nil {
		return err
	}
	direct, proxy := ruleset.NewSets(), ruleset.NewSets()
	var parents []*geodata.Selection
	for _, selection := range geo.Selections {
		if len(selection.Remaining) > 0 {
			parents = append(parents, selection)
			continue
		}
		dest := direct
		if selection.Action == "proxy" {
			dest = proxy
		}
		for item := range selection.Items {
			dest.Add(item.Kind, item.Value)
		}
	}
	for _, action := range []struct {
		name string
		refs []string
		set  ruleset.Sets
	}{{"direct", mapping.Direct, direct}, {"proxy", mapping.Proxy, proxy}} {
		for _, ref := range action.refs {
			if !strings.HasPrefix(ref, "URL:") {
				continue
			}
			downloadURL := mapping.Downloads[ref]
			name := filepath.Base(strings.SplitN(downloadURL, "?", 2)[0])
			path := filepath.Join(dataDir, recordpath.PayloadSnapshotName(name))
			sourceMatchers := ruleset.NewSets()
			switch strings.ToLower(filepath.Ext(name)) {
			case ".mrs":
				path += ".txt"
				if err := addMihomoDomainText(path, sourceMatchers); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
			case ".yaml":
				if err := provider.AddClassicalYAML(path, sourceMatchers); err != nil {
					return fmt.Errorf("%s source %s: %w", action.name, name, err)
				}
			default:
				return fmt.Errorf("unsupported mapped source %q", ref)
			}
			recordName := recordpath.ForSource(name)
			if err := sourceMatchers.Write(filepath.Join(recordsDir, "aether_sailor", "rules", recordName), version); err != nil {
				return fmt.Errorf("write Aethersailor record %s: %w", name, err)
			}
			// Preserve the full source record before applying build-only filters.
			filterForBuild(sourceMatchers, name, excludedPorts)
			action.set.Merge(sourceMatchers)
		}
	}
	// Fold broad direct parents into the same build record. Drop only
	// matchers already covered by the other direct domain sources.
	if len(parents) > 0 {
		domains := map[geodata.Item]struct{}{}
		for kind, values := range direct {
			if !strings.HasPrefix(kind, "domain") {
				continue
			}
			for value := range values {
				domains[geodata.Item{Kind: kind, Value: value}] = struct{}{}
			}
		}
		idx := geodata.BuildIndex(domains)
		for _, s := range parents {
			for item := range s.Items {
				if !idx.Covers(item) {
					direct.Add(item.Kind, item.Value)
				}
			}
		}
	}
	if err := direct.Write(filepath.Join(recordsDir, "build", "route_upstream_direct_source.json"), version); err != nil {
		return fmt.Errorf("write direct rules: %w", err)
	}
	if err := proxy.Write(filepath.Join(recordsDir, "build", "route_upstream_proxy_source.json"), version); err != nil {
		return fmt.Errorf("write proxy rules: %w", err)
	}
	return nil
}

// The mapped MRS domain tries contain only exact names and inclusive suffixes.
func addMihomoDomainText(path string, destination ruleset.Sets) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !utf8.Valid(data) {
		return errors.New("invalid MRS text encoding")
	}
	for lineNumber, raw := range strings.Split(string(data), "\n") {
		value := strings.TrimSpace(raw)
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		kind := "domain"
		if rest, ok := strings.CutPrefix(value, "+."); ok {
			kind, value = "domain_suffix", rest
		}
		if strings.ContainsAny(value, ",+") {
			return fmt.Errorf("line %d: unsupported MRS domain pattern", lineNumber+1)
		}
		value, err := ruleset.Normalize(kind, value)
		if err != nil {
			return fmt.Errorf("line %d: %w", lineNumber+1, err)
		}
		destination.Add(kind, value)
	}
	if destination.Count() == 0 {
		return errors.New("empty MRS domain list")
	}
	return nil
}

func filterForBuild(s ruleset.Sets, name string, excluded []string) {
	for cidr := range s["ip_cidr"] {
		if strings.Contains(cidr, ":") {
			delete(s["ip_cidr"], cidr)
		}
	}
	if name != "Custom_Port_Direct.yaml" {
		return
	}
	blocked := ruleset.NewSets()
	for _, span := range excluded {
		blocked.Add("port_range", span)
	}
	s.ExcludePorts("port", blocked)
}
