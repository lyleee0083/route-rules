package provider

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/lyleee0083/route-rules/internal/rule_set"
)

func TestClassicalYAML(t *testing.T) {
	yamlPath := filepath.Join(t.TempDir(), "rules.yaml")
	yamlData := "# TOTAL: 4\npayload:\n  - DOMAIN,Example.COM.\n  - DOMAIN-SUFFIX,+.Sub.Example.ORG.\n  - DOMAIN-KEYWORD,.Track.\n  - DOMAIN-REGEX,^host[0-9]{1,3}\\.example\\.org$\n"
	if err := os.WriteFile(yamlPath, []byte(yamlData), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlGot := ruleset.NewSets()
	if err := AddClassicalYAML(yamlPath, yamlGot); err != nil {
		t.Fatal(err)
	}
	yamlWant := ruleset.NewSets()
	yamlWant.Add("domain", "example.com")
	yamlWant.Add("domain_suffix", "sub.example.org")
	yamlWant.Add("domain_keyword", ".track.")
	yamlWant.Add("domain_regex", `^host[0-9]{1,3}\.example\.org$`)
	if !reflect.DeepEqual(yamlGot, yamlWant) {
		t.Fatalf("unexpected classical YAML conversion: %v", yamlGot)
	}

	for _, bad := range []string{
		"# TOTAL: 2\npayload:\n  - IP-CIDR,192.0.2.1/32\n",
		"# TOTAL: 1\n# TOTAL: 1\npayload:\n  - DST-PORT,443\n",
		"payload:\n  - IP-CIDR,2001:db8::/32\n",
		"payload:\n  - DOMAIN,\xff.example.org\n",
		"payload:\n  - IP-CIDR6,192.0.2.0/24\n",
		"payload:\n  - IP-CIDR6,2001:db8::/32,unknown\n",
		"payload:\n  - DST-PORT,0\n",
		"payload:\n  - SRC-PORT,90-80\n",
		"payload:\n  - DOMAIN,example.org,no-resolve\n",
		"payload:\n  - DOMAIN-SUFFIX,.example.org\n",
		"payload:\n  - DOMAIN-SUFFIX,+..example.org\n",
		"# missing payload\n",
		"payload:\n",
		"  - DOMAIN,example.org\n",
		"payload:\n  - DOMAIN,example.org\npayload:\n  - DOMAIN,extra.org\n",
		"payload:\n  -DOMAIN,example.org\n",
		"payload:\n  - 'DOMAIN,example.org\n",
		"payload:\n  - DOMAIN,\n",
		"payload:\n  - DOMAIN-SUFFIX,.\n",
		"payload:\n  - DOMAIN-SUFFIX,..example.org\n",
		"payload:\n  - DOMAIN-REGEX,[\n",
		"payload:\n  - DOMAIN-REGEX,^foo$,no-resolve\n",
	} {
		if err := os.WriteFile(yamlPath, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := AddClassicalYAML(yamlPath, ruleset.NewSets()); err == nil {
			t.Fatalf("accepted malformed classical YAML %q", bad)
		}
	}
}

func TestClassicalPortDirections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ports.yaml")
	if err := os.WriteFile(path, []byte("# TOTAL: 2\npayload:\n  - DST-PORT,443,1000-2000\n  - SRC-PORT,53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got := ruleset.NewSets()
	if err := AddClassicalYAML(path, got); err != nil {
		t.Fatal(err)
	}
	if got.Count() != 3 || !got.Covers("port", "443") || !got.Covers("port_range", "1000:2000") || !got.Covers("source_port", "53") {
		t.Fatal(got)
	}
}
