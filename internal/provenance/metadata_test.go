package provenance

import (
	"strings"
	"testing"
)

func TestSourceRevisionsRequireFullCommits(t *testing.T) {
	for _, revisions := range []map[string]string{nil, {"217_heidai": "dist", "aether_sailor": strings.Repeat("a", 40)}, {"217_heidai": strings.Repeat("a", 40), "aether_sailor": strings.Repeat("b", 7)}} {
		if CheckSourceRevisions(revisions) == nil {
			t.Fatal("accepted an incomplete source revision")
		}
	}
}

func TestMihomoAlphaVersions(t *testing.T) {
	for _, valid := range []string{"alpha-9417623", "alpha-449589c", "alpha-" + strings.Repeat("a", 40)} {
		if !MihomoAlpha(valid) {
			t.Errorf("rejected valid version %q", valid)
		}
	}
	for _, invalid := range []string{"", "v1.19.35", "Prerelease-Alpha", "alpha-123xyz0", "alpha-123456"} {
		if MihomoAlpha(invalid) {
			t.Errorf("accepted invalid version %q", invalid)
		}
	}
}

func TestToolDigests(t *testing.T) {
	valid := strings.Repeat("a", 64)
	versions := map[string]string{"mihomo": "alpha-abcdef1"}
	for _, value := range []string{valid, valid[:63], strings.ToUpper(valid), "sha256:" + valid, strings.Repeat("z", 64)} {
		err := CheckTools(versions, map[string]string{"mihomo": value})
		if (err == nil) != (value == valid) {
			t.Fatalf("digest %q: %v", value, err)
		}
	}
	if CheckTools(map[string]string{"mihomo": "alpha-abcdef1", "extra": "1"}, map[string]string{"mihomo": valid, "extra": valid}) == nil {
		t.Fatal("accepted unexpected extra tool")
	}
}
