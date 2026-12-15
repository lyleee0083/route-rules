package pathcheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckDirectoryAcceptsRealDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := CheckDirectory(dir); err != nil {
		t.Fatalf("CheckDirectory(%q) = %v", dir, err)
	}
}

func TestCheckDirectoryRejectsSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if err := CheckDirectory(filepath.Join(link, "child")); err == nil {
		t.Fatal("CheckDirectory() accepted a path with a symlinked parent")
	}
}
