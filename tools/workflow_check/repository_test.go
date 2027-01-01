package workflowcheck

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestBuildTriggersAndPermissions(t *testing.T) {
	workflow := readWorkflow(t)
	for _, event := range []string{"pull_request", "push"} {
		_, body, ok := strings.Cut(workflow, "\n  "+event+":\n")
		if !ok {
			t.Fatalf("missing trigger %s", event)
		}
		body = regexp.MustCompile(`(?m)^  [a-z_]+:`).Split(body, 2)[0]
		if !strings.Contains(body, "branches: [sing-box]") {
			t.Errorf("wrong branch for %s", event)
		}
		if event == "push" {
			if strings.TrimSpace(body) != "branches: [sing-box]\n    paths: *build_paths" {
				t.Error("push must reuse the pull request paths")
			}
			continue
		}
		if !strings.Contains(body, "paths: &build_paths") {
			t.Error("missing shared path list")
		}
		for _, path := range []string{
			".gitattributes", ".gitignore", ".github/workflows/build.yml",
			"AGENTS.md", "README.md", "LICENSE", "go.mod", "go.sum",
			"cmd/**", "internal/**", "tools/**", "config/**", "custom/**",
			"upstream/**", "docs/**", "licenses/**", "upstream_notice.md",
		} {
			if !strings.Contains(body, "      - \""+path+"\"") {
				t.Errorf("missing workflow input %s", path)
			}
		}
	}
	pin := regexp.MustCompile(`^uses: actions/[a-z-]+@[a-f0-9]{40}(?: |$)`)
	for line := range strings.SplitSeq(workflow, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "uses:") && !pin.MatchString(line) {
			t.Errorf("unverified action pin: %s", line)
		}
	}
	_, publisher, _ := strings.Cut(workflow, "\n  commit-upstream:\n")
	publisher, build, _ := strings.Cut(publisher, "\n  build:\n")
	for line := range strings.SplitSeq(build, "\n") {
		if strings.Contains(line, "GH_TOKEN:") && !strings.Contains(line, "github.event_name != 'pull_request'") {
			t.Error("the PR build must not pass credentials to repository commands")
		}
	}
	if strings.Count(workflow, "contents: write") != 1 || !strings.Contains(publisher, "contents: write") || !strings.Contains(publisher, "github.ref == 'refs/heads/sing-box'") {
		t.Error("only the branch publication job may write")
	}
}

func TestRuntimeOutputGuards(t *testing.T) {
	script, err := filepath.Abs("../build_runtime.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "dist"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dist", "previous"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ dir, message string }{
		{"dist", "empty artifact directory"},
		{"work/rule_sets", "separate from compiler inputs"},
		{"work/../other", "cannot contain traversal"},
		{"outside", "under work/ or dist/"},
	} {
		cmd := exec.Command("bash", script)
		cmd.Dir = root
		cmd.Env = append(cmd.Environ(), "BUILD_WORK_DIR=work", "SING_BOX_COMPILER="+script, "ARTIFACT_DIR="+tc.dir)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), tc.message) {
			t.Errorf("unexpected result for %s: %v %s", tc.dir, err, out)
		}
	}
	if files, err := os.ReadDir(root); err != nil || len(files) != 1 {
		t.Fatal("failed preflight changed build tree")
	}
	stale := filepath.Join(root, "work", "rule_sets")
	if err := os.MkdirAll(stale, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "stale.json"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Dir = root
	cmd.Env = append(cmd.Environ(), "BUILD_WORK_DIR=work", "SING_BOX_COMPILER="+script, "ARTIFACT_DIR=dist/fresh")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "existing rule_sets") {
		t.Errorf("expected stale rule_sets rejection, got: %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(root, "dist", "fresh")); !os.IsNotExist(err) {
		t.Fatal("failed rule_sets preflight created artifact directory")
	}
}

func TestNoLegacyGoImports(t *testing.T) {
	fset := token.NewFileSet()
	for _, dir := range []string{"../../cmd", "../../internal", "../../tools"} {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, spec := range file.Imports {
				imp, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				if imp == "encoding/json" || imp == "sort" {
					t.Errorf("%s imports legacy standard library package %q", path, imp)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
