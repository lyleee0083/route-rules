package workflowcheck

import (
	"os"
	"strings"
	"testing"
)

func readWorkflow(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../.github/workflows/build.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestUpstreamReviewPrecedesPublication(t *testing.T) {
	workflow := readWorkflow(t)
	start := strings.Index(workflow, "\n  sync-upstream:\n")
	end := strings.Index(workflow, "\n  commit-upstream:\n")
	if start < 0 || end <= start {
		t.Fatal("missing upstream jobs")
	}
	sync := workflow[start:end]
	last := -1
	for _, step := range []string{
		"Transform snapshots into committed data records",
		"Review candidate Geo data before publication",
		"Verify candidate provider records",
		"Review candidate index before publication",
		"Require candidate reviews before publishing snapshots",
		"Verify candidate GitHub source revisions",
		"Build and validate candidate runtime artifact",
		"Upload generated upstream snapshots and records",
	} {
		at := strings.Index(sync, "      - name: "+step+"\n")
		if at <= last {
			t.Fatalf("missing or out-of-order step %q", step)
		}
		last = at
	}
	gate := sync[strings.Index(sync, "      - name: Require candidate reviews"):last]
	for _, required := range []string{"steps.candidate-geo.outcome != 'success'", "steps.candidate-index.outcome != 'success'", "exit 1"} {
		if !strings.Contains(gate, required) {
			t.Errorf("candidate gate lacks %q", required)
		}
	}
	commit := workflow[end:]
	if !strings.Contains(commit, "    needs: [validate, sync-upstream]") {
		t.Fatal("write-enabled job must depend on successful upstream review")
	}
}

func TestSnapshotImportPrecedesManifest(t *testing.T) {
	workflow := readWorkflow(t)
	start := strings.Index(workflow, "go run ./cmd/upstream_import -records-dir upstream/records")
	end := strings.Index(workflow, "go run ./cmd/snapshot_records ")
	if start < 0 || end <= start || strings.Contains(workflow, "work/rule_sets") {
		t.Fatal("write all upstream records directly before generating the manifest")
	}
}

func TestRuntimeValidationAndPrivacyGates(t *testing.T) {
	workflow := readWorkflow(t)
	for _, pair := range [][2]string{
		{"Check downloaded snapshots for credentials", "Transform snapshots into committed data records"},
		{"Check candidate records for credentials", "Review candidate Geo data before publication"},
		{"Check committed snapshots and records for credentials", "Verify committed provider records"},
		{"Verify committed GitHub source revisions", "Build and validate runtime artifact"},
	} {
		first := strings.Index(workflow, "      - name: "+pair[0]+"\n")
		second := strings.Index(workflow, "      - name: "+pair[1]+"\n")
		if first < 0 || second <= first {
			t.Errorf("missing or out-of-order steps %q and %q", pair[0], pair[1])
		}
	}
	for _, stage := range []string{"candidate", "committed"} {
		if !strings.Contains(workflow, "- name: Verify "+stage+" provider records\n        run: go run ./tools/provider_check\n") {
			t.Errorf("missing %s provider replay", stage)
		}
	}
	if got := strings.Count(workflow, "run: bash tools/build_runtime.sh"); got != 2 {
		t.Fatalf("candidate and committed builds must use the same validator, found %d", got)
	}
}

func TestArchiveAndCheckoutGates(t *testing.T) {
	workflow := readWorkflow(t)
	data, err := os.ReadFile("../download_assets.sh")
	if err != nil {
		t.Fatal(err)
	}
	helper := string(data)
	if strings.Contains(workflow, "fetch-depth: 0") || !strings.Contains(workflow, "fetch --depth=1 --no-tags origin refs/heads/mihomo") {
		t.Error("snapshot jobs only need the checked revision and the current remote tip")
	}
	if !strings.Contains(helper, "--proto '=https' --proto-redir '=https'") {
		t.Error("require HTTPS for downloads and redirects")
	}
	if strings.Count(workflow, "source tools/download_assets.sh") != 3 || strings.Count(workflow, "download_mihomo ") != 2 ||
		!strings.Contains(workflow, `download_mihomo "$mihomo_version" "$mihomo_asset" "$mihomo_sha256"`) ||
		!strings.Contains(workflow, `download_mihomo "$version" "$asset" "$sha256"`) ||
		!strings.Contains(helper, `go run ./tools/release_check -archive work/mihomo.gz -sha256 "$mihomo_sha256"`) ||
		strings.Contains(workflow+helper, "tar -x") || strings.Contains(workflow+helper, "gzip -d") {
		t.Error("all executable downloads must use the checked Mihomo unpacker")
	}
	for _, gate := range []string{
		"skip-decompress: true", "digest-mismatch: error", "steps.snapshots.outputs.artifact-digest",
		"git add -u -- upstream/data upstream/records", "path not in reviewed",
		"needs.sync-upstream.outputs.artifact_sha256", "git write-tree", "git rev-parse HEAD^{tree}",
		"git rev-parse HEAD^", "test \"$actual\" = \"$EXPECTED_SHA\"",
	} {
		if !strings.Contains(workflow, gate) {
			t.Errorf("missing gate %q", gate)
		}
	}
}

func TestFilterSnapshotsUseOneRevision(t *testing.T) {
	workflow := readWorkflow(t)
	const base = "https://raw.githubusercontent.com/217heidai/adblockfilters/"
	if strings.Count(workflow, base) != 2 || strings.Count(workflow, "gh api repos/217heidai/adblockfilters/commits/dist") != 1 {
		t.Fatal("expected two snapshots pinned to one dist commit")
	}
	for _, name := range []string{"adblockdns.txt", "adblockfilters.txt"} {
		if !strings.Contains(workflow, base+"$adblock_revision/"+name) {
			t.Errorf("missing pinned filter %s", name)
		}
	}
}

func TestMihomoBuildAndValidationGates(t *testing.T) {
	buildScriptBytes, err := os.ReadFile("../build_runtime.sh")
	if err != nil {
		t.Fatal(err)
	}
	buildScript := string(buildScriptBytes)
	for _, required := range []string{
		`mihomo="${MIHOMO_BIN:?Set MIHOMO_BIN to the verified Mihomo executable}"`,
		`jq -er '.tools["mihomo"]' upstream/records/manifest.json`,
		`"$mihomo" convert-ruleset "$behavior" text "$src" "$artifact_dir/config/$stem.mrs"`,
		`cp "$src" "$artifact_dir/config/$stem.yaml"`,
		`"$mihomo" -t -d "$examples_home" -f config/mihomo_outbound_examples.yaml`,
		`"$mihomo" -t -d "$artifact_dir" -f "$runtime"`,
		`go run ./tools/output_check`,
	} {
		if !strings.Contains(buildScript, required) {
			t.Errorf("build_runtime.sh missing gate %q", required)
		}
	}
	workflow := readWorkflow(t)
	if strings.Contains(strings.ToLower(workflow+buildScript), "sing-box") || strings.Contains(strings.ToLower(workflow+buildScript), "sing_box") {
		t.Error("mihomo branch workflow and build script must not retain sing-box references")
	}
	if strings.Count(workflow, "X-GitHub-Api-Version: 2026-03-10") < 5 {
		t.Error("workflow REST calls must send the current GitHub REST API version header")
	}
	for _, required := range []string{
		`gofmt -l $(git ls-files '*.go')`,
		"go mod verify",
		`for script in tools/*.sh; do bash -n "$script"; done`,
		"go test -race ./...",
		"reject_duplicates",
		`select(.draft == false and .prerelease == false)`,
	} {
		if !strings.Contains(workflow, required) {
			t.Errorf("workflow missing validation gate %q", required)
		}
	}
}
