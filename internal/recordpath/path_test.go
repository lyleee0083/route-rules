package recordpath

import "testing"

func TestForSourceUsesLowercaseKebabRecordNames(t *testing.T) {
	tests := []struct {
		source string
		want   string
	}{
		{
			source: "aethersailor/rule/Custom_Direct_Classical_IP.yaml",
			want:   "custom-direct-classical-ip.json",
		},
		{
			source: "aethersailor/rule/Steam_CDN_Classical.yaml",
			want:   "steam-cdn-classical.json",
		},
	}

	for _, test := range tests {
		if got := ForSource(test.source); got != test.want {
			t.Errorf("ForSource(%q) = %q, want %q", test.source, got, test.want)
		}
	}
}
