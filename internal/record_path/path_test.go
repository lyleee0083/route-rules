package recordpath

import (
	"path/filepath"
	"testing"
)

func TestForSourceUsesLowercaseUnderscoreRecordNames(t *testing.T) {
	tests := []struct {
		source string
		want   string
	}{
		{
			source: "aether_sailor/rule/Custom_Direct_Classical_IP.yaml",
			want:   "custom_direct_classical_ip.json",
		},
		{
			source: "aether_sailor/rule/Steam_CDN_Classical.yaml",
			want:   "steam_cdn_classical.json",
		},
	}

	for _, test := range tests {
		if got := ForSource(test.source); got != test.want {
			t.Errorf("ForSource(%q) = %q, want %q", test.source, got, test.want)
		}
	}
}

func TestPayloadSnapshotName(t *testing.T) {
	for _, source := range []string{"Custom_Direct_Classical_IP.yaml", "Steam_CDN_Classical.yaml"} {
		if got := PayloadSnapshotName(source); got != ForSource(source)[:len(ForSource(source))-len(".json")]+filepath.Ext(source) {
			t.Errorf("inconsistent stored names for %q", source)
		}
	}
}
