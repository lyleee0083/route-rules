package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckOutboundTLSRequiresCertificateVerification(t *testing.T) {
	var insecure outboundSecurity
	insecure.Type = "anytls"
	insecure.Tag = "example-anytls"
	insecure.TLS.Insecure = true
	if err := checkOutboundTLS([]outboundSecurity{insecure}); err == nil {
		t.Fatal("checkOutboundTLS() accepted an outbound with certificate verification disabled")
	}

	var secure outboundSecurity
	secure.Type = "anytls"
	if err := checkOutboundTLS([]outboundSecurity{secure}); err != nil {
		t.Fatalf("checkOutboundTLS() rejected the secure default: %v", err)
	}
}

func TestCheckReferencesRejectsMismatchedRuleSetFiles(t *testing.T) {
	config, rulesDir, sets := makeReferenceFixture(t)

	var rejectIndex, directIndex = -1, -1
	for index, ref := range config.Route.RuleSet {
		switch ref.Tag {
		case "route-custom-reject":
			rejectIndex = index
		case "route-custom-direct":
			directIndex = index
		}
	}
	if rejectIndex < 0 || directIndex < 0 {
		t.Fatal("runtime template must reference both custom reject and direct sets")
	}
	config.Route.RuleSet[rejectIndex].Path, config.Route.RuleSet[directIndex].Path =
		config.Route.RuleSet[directIndex].Path, config.Route.RuleSet[rejectIndex].Path

	if err := checkReferences(config, rulesDir, sets); err == nil {
		t.Fatal("checkReferences() accepted reject and direct tags pointing to each other's SRS files")
	}
}

func TestCheckReferencesRejectsSymlinkedRuleSetFile(t *testing.T) {
	config, rulesDir, sets := makeReferenceFixture(t)
	const tag = "route-custom-reject"
	output := filepath.Join(rulesDir, tag+".srs")
	if err := os.Remove(output); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.srs")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, output); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if err := checkReferences(config, rulesDir, sets); err == nil {
		t.Fatal("checkReferences() accepted a symlinked rule-set output")
	}
}

func TestCheckReferencesRejectsSymlinkedOutputDirectoryParent(t *testing.T) {
	config, rulesDir, sets := makeReferenceFixture(t)
	linkedParent := filepath.Join(t.TempDir(), "linked-output")
	if err := os.Symlink(filepath.Dir(rulesDir), linkedParent); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if err := checkReferences(config, filepath.Join(linkedParent, "config"), sets); err == nil {
		t.Fatal("checkReferences() accepted an output directory under a symlinked parent")
	}
}

func TestCheckArtifactFilesRejectsSymlinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sing-box.runtime.template.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.srs")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "route-custom-reject.srs")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if err := checkArtifactFiles(dir, runtimeConfigWithRuleSet("route-custom-reject")); err == nil {
		t.Fatal("checkArtifactFiles() accepted a symlinked artifact")
	}
}

func TestCheckArtifactFilesRejectsUnexpectedFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sing-box.runtime.template.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"route-custom-reject.srs", "stale-rules.srs"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := checkArtifactFiles(dir, runtimeConfigWithRuleSet("route-custom-reject")); err == nil {
		t.Fatal("checkArtifactFiles() accepted an unexpected stale SRS file")
	}
}

func runtimeConfigWithRuleSet(tag string) runtimeConfig {
	var config runtimeConfig
	config.Route.RuleSet = []setReference{{
		Tag:    tag,
		Path:   "config/" + tag + ".srs",
		Type:   "local",
		Format: "binary",
	}}
	return config
}

func makeReferenceFixture(t *testing.T) (runtimeConfig, string, map[string]matcherSets) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "sing-box.runtime.template.json"))
	if err != nil {
		t.Fatal(err)
	}
	var config runtimeConfig
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	rulesDir := filepath.Join(root, "config")
	if err := os.Mkdir(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sets := make(map[string]matcherSets)
	for _, ref := range config.Route.RuleSet {
		path := filepath.Join(root, filepath.FromSlash(ref.Path))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		sets[ref.Tag] = newMatcherSets()
	}
	return config, rulesDir, sets
}

func TestCheckOutboundExamplesRejectsDisabledVerification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "examples.json")
	data := []byte(`{"outbounds":[{"type":"anytls","tag":"unsafe","tls":{"insecure":true}}]}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOutboundExamples(path); err == nil || !strings.Contains(err.Error(), "disables TLS certificate verification") {
		t.Fatalf("checkOutboundExamples() error = %v, want TLS verification error", err)
	}
}

func TestCheckOutboundExamplesRejectsEmptyOutbounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "examples.json")
	if err := os.WriteFile(path, []byte(`{"outbounds":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOutboundExamples(path); err == nil || !strings.Contains(err.Error(), "no outbounds") {
		t.Fatalf("checkOutboundExamples() error = %v, want empty outbound error", err)
	}
}
