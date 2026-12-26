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

func TestPrereleaseVersions(t *testing.T) {
	const beta, alpha = "1.15.0-beta.4", "alpha-9417623"
	if err := checkVersions(beta, alpha); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{"1.14.10", alpha}, {"1.15.0-alpha.4", alpha}, {"1.15.0-beta", alpha},
		{beta, "v1.19.35"}, {beta, "Prerelease-Alpha"}, {beta, "alpha-123xyz0"},
	} {
		if checkVersions(pair[0], pair[1]) == nil {
			t.Errorf("accepted %q", pair)
		}
	}
}

func TestToolDigests(t *testing.T) {
	versions := map[string]string{"sing-box": "1.15.0-beta.6", "mihomo": "alpha-abcdef1"}
	valid := strings.Repeat("a", 64)
	for _, value := range []string{valid, valid[:63], strings.ToUpper(valid), "sha256:" + valid, strings.Repeat("z", 64)} {
		err := CheckTools(versions, map[string]string{"sing-box": value, "mihomo": valid})
		if (err == nil) != (value == valid) {
			t.Fatalf("digest %q: %v", value, err)
		}
	}
}
