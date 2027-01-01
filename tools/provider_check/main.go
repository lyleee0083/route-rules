// Replay every mapped provider record from its retained snapshot.
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/lyleee0083/route-rules/internal/mrs_domain"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/provider"
	"github.com/lyleee0083/route-rules/internal/record_path"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func main() {
	version, err := ruleset.RecordedVersion("upstream/records/manifest.json")
	if err == nil {
		err = checkProviders(version, "upstream/data/aether_sailor/rule", "upstream/records/aether_sailor/rules")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "provider-check:", err)
		os.Exit(1)
	}
}

func checkProviders(version int, dataDir, recordDir string) error {
	for _, name := range policy.PayloadNames() {
		source := filepath.Join(dataDir, recordpath.PayloadSnapshotName(name))
		want, err := replay(source, version)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		path := filepath.Join(recordDir, recordpath.ForSource(name))
		got, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(want, got) {
			return fmt.Errorf("%s differs from its normalized snapshot", path)
		}
	}
	return nil
}

func replay(path string, version int) ([]byte, error) {
	set := ruleset.NewSets()
	switch filepath.Ext(path) {
	case ".mrs":
		// Independently decode the binary trie instead of trusting converter output.
		matchers, err := mrsdomain.Read(path)
		if err != nil {
			return nil, err
		}
		for _, m := range matchers {
			value, err := ruleset.Normalize(m.Kind, m.Value)
			if err != nil {
				return nil, err
			}
			set.Add(m.Kind, value)
		}
	case ".yaml":
		if err := provider.AddClassicalYAML(path, set); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported provider format %s", filepath.Ext(path))
	}
	if set.Count() == 0 {
		return nil, fmt.Errorf("empty provider snapshot")
	}
	doc, err := set.Document(version)
	if err != nil {
		return nil, err
	}
	return doc.Encode()
}
