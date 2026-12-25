package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lyleee0083/route-rules/internal/mrs_domain"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/record_path"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

// Check the committed MRS domain records against the retained binary snapshots.
func main() {
	if err := checkProviders("upstream/data/aether_sailor/rule", "upstream/records/aether_sailor/rules"); err != nil {
		fmt.Fprintln(os.Stderr, "provider-check:", err)
		os.Exit(1)
	}
}

func checkProviders(dataDir, recordDir string) error {
	for _, name := range policy.PayloadNames() {
		if !strings.HasSuffix(name, ".mrs") {
			continue
		}
		matchers, err := mrsdomain.Read(filepath.Join(dataDir, recordpath.PayloadSnapshotName(name)))
		if err != nil {
			return err
		}
		want := make(map[mrsdomain.Matcher]bool, len(matchers))
		for _, m := range matchers {
			m.Value = strings.TrimSuffix(m.Value, ".")
			if m.Value == "" || strings.HasPrefix(m.Value, ".") || strings.HasSuffix(m.Value, ".") || strings.Contains(m.Value, "..") {
				return fmt.Errorf("%s contains an invalid domain pattern", name)
			}
			want[m] = true
		}
		path := filepath.Join(recordDir, recordpath.ForSource(name))
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		doc, err := ruleset.Decode(data, ruleset.GeneratedVersion)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		got := make(map[mrsdomain.Matcher]bool)
		for _, rule := range doc.Rules {
			kind, values, err := rule.Matcher()
			if err != nil || (kind != "domain" && kind != "domain_suffix") {
				return fmt.Errorf("%s contains an unsupported matcher", path)
			}
			for _, value := range values {
				m := mrsdomain.Matcher{Kind: kind, Value: value}
				if got[m] {
					return fmt.Errorf("%s contains duplicate matchers", path)
				}
				got[m] = true
			}
		}
		if len(want) == 0 || len(want) != len(got) {
			return fmt.Errorf("%s differs from its MRS snapshot", path)
		}
		for m := range want {
			if !got[m] {
				return fmt.Errorf("%s differs from its MRS snapshot", path)
			}
		}
	}
	return nil
}
