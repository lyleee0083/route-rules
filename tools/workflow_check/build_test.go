package workflowcheck

import (
	"os"
	"strings"
	"testing"
)

func TestUpstreamReviewPrecedesPublication(t *testing.T) {
	data, err := os.ReadFile("../../.github/workflows/build.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)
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
		"Review candidate index before publication",
		"Require candidate reviews before publishing snapshots",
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
