package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/record_path"
	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestProviderReplay(t *testing.T) {
	const data = "../../upstream/data/aether_sailor/rule"
	const files = "../../upstream/records/aether_sailor/rules"
	version, err := ruleset.RecordedVersion("../../upstream/records/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range policy.PayloadNames() {
		file := recordpath.ForSource(name)
		b, err := os.ReadFile(filepath.Join(files, file))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkProviders(version, data, dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range policy.PayloadNames() {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(dir, recordpath.ForSource(name))
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, fmt.Appendf(nil, `{"version":%d,"rules":[{"domain":["example.org"]}]}`, version), 0600); err != nil {
				t.Fatal(err)
			}
			if err := checkProviders(version, data, dir); err == nil {
				t.Error("accepted a record unrelated to its snapshot")
			}
			if err := os.WriteFile(file, b, 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
}
