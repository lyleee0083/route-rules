package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestValidateArtifactAcceptsExpectedDirectories(t *testing.T) {
	root := makeArtifact(t)
	writeArtifactFile(t, root, "data/source.txt", "source")
	writeArtifactFile(t, root, "records/manifest.json", "{}\n")

	if err := validateArtifact(root); err != nil {
		t.Fatalf("validateArtifact() error = %v", err)
	}
}

func TestValidateArtifactRejectsUnexpectedTopLevelPath(t *testing.T) {
	root := makeArtifact(t)
	writeArtifactFile(t, root, "extra.txt", "unexpected")

	if err := validateArtifact(root); err == nil || !strings.Contains(err.Error(), "exactly the data and records") {
		t.Fatalf("validateArtifact() error = %v, want unexpected top-level path error", err)
	}
}

func TestValidateArtifactRejectsSymlinkRoot(t *testing.T) {
	root := t.TempDir()
	target := makeArtifact(t)
	link := filepath.Join(root, "artifact")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if err := validateArtifact(link); err == nil || !strings.Contains(err.Error(), "regular directory") {
		t.Fatalf("validateArtifact() error = %v, want root symlink error", err)
	}
}

func TestValidateArtifactRejectsSymlinks(t *testing.T) {
	root := makeArtifact(t)
	if err := os.Symlink("missing", filepath.Join(root, "data", "link")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if err := validateArtifact(root); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("validateArtifact() error = %v, want symbolic link error", err)
	}
}

func TestValidateArtifactRejectsSpecialFiles(t *testing.T) {
	root := makeArtifact(t)
	// Unix socket addresses are short even when the test root is a long CI path.
	t.Chdir(root)
	path := filepath.Join("data", "socket")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("Unix sockets are unavailable: %v", err)
	}
	defer listener.Close()

	if err := validateArtifact(root); err == nil || !strings.Contains(err.Error(), "special file") {
		t.Fatalf("validateArtifact() error = %v, want special file error", err)
	}
}

func TestValidateArtifactRejectsUnsafeAndCaseCollidingPaths(t *testing.T) {
	for _, names := range [][]string{{"data/.git/config"}, {"data/Rule.json", "data/rule.json"}} {
		root := makeArtifact(t)
		for _, name := range names {
			writeArtifactFile(t, root, name, "x")
		}
		if err := validateArtifact(root); err == nil {
			t.Fatalf("validateArtifact() accepted unsafe paths %q", names)
		}
	}
}

func TestValidateArtifactRejectsWindowsReservedAndTrailingDotPaths(t *testing.T) {
	for _, name := range []string{"data/CON.txt", "records/lpt9.dat", "data/trailing."} {
		root := makeArtifact(t)
		writeArtifactFile(t, root, name, "x")
		if err := validateArtifact(root); err == nil {
			t.Errorf("validateArtifact() accepted Windows-incompatible path %q", name)
		}
	}
}

func TestValidateArtifactRejectsTooManyEntries(t *testing.T) {
	root := makeArtifact(t)
	for i := 0; i <= maxArtifactEntries; i++ {
		writeArtifactFile(t, root, filepath.Join("data", "file-"+strconv.Itoa(i)), "x")
	}

	if err := validateArtifact(root); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("validateArtifact() error = %v, want entry-count error", err)
	}
}

func TestValidateArtifactRejectsOversizedFile(t *testing.T) {
	root := makeArtifact(t)
	path := filepath.Join(root, "data", "large.bin")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxArtifactFileSize + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	if err := validateArtifact(root); err == nil || !strings.Contains(err.Error(), "file") {
		t.Fatalf("validateArtifact() error = %v, want per-file size error", err)
	}
}

func TestValidateArtifactRejectsOversizedTotal(t *testing.T) {
	root := makeArtifact(t)
	for i := 0; i < 6; i++ {
		path := filepath.Join(root, "data", "large-"+strconv.Itoa(i)+".bin")
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Truncate(maxArtifactFileSize); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}

	if err := validateArtifact(root); err == nil || !strings.Contains(err.Error(), "total limit") {
		t.Fatalf("validateArtifact() error = %v, want total size error", err)
	}
}

func makeArtifact(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range []string{"data", "records"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func writeArtifactFile(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRejectRedirectedArtifactParent(t *testing.T) {
	root := makeArtifact(t)
	link := filepath.Join(t.TempDir(), "redirect")
	if err := os.Symlink(filepath.Dir(root), link); err != nil {
		t.Skip(err)
	}
	if err := validateArtifact(filepath.Join(link, filepath.Base(root))); err == nil {
		t.Fatal("accepted an artifact under a linked directory")
	}
}
