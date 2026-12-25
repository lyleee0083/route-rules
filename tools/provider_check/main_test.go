package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCommittedMRSRecordsAndMismatch(t *testing.T) {
	data := "../../upstream/data/aether_sailor/rule"
	files := "../../upstream/records/aether_sailor/rules"
	if err := checkProviders(data, files); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"custom_direct_domain.json", "custom_proxy_domain.json"} {
		b, err := os.ReadFile(filepath.Join(files, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "custom_direct_domain.json"), []byte(`{"version":2,"rules":[{"domain":["example.org"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkProviders(data, dir); err == nil {
		t.Fatal("accepted a record unrelated to its MRS snapshot")
	}
}
