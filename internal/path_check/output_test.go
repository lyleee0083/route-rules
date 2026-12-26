package pathcheck

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileDoesNotFollowAliases(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "original")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "alias")
	if err := os.Link(target, link); err != nil {
		t.Skip(err)
	}
	if err := WriteFile(link, []byte("new")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(link)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("lost output permissions")
	}
	for _, path := range []string{target, root} {
		sym := filepath.Join(root, "redirect_"+filepath.Base(path))
		if err := os.Symlink(path, sym); err != nil {
			t.Skip(err)
		}
		if path == root {
			sym = filepath.Join(sym, "nested", "output")
		}
		if err := WriteFile(sym, []byte("replace")); err == nil {
			t.Fatal("followed a symlink")
		}
	}
	if _, err := os.Stat(filepath.Join(root, "nested")); !os.IsNotExist(err) {
		t.Fatal("created directory through link")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "keep" {
		t.Fatal("changed original file")
	}
}

func TestWriteFileCreatesOnlyRealDirectories(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{".Git", "GIT~1"} {
		if err := WriteFile(filepath.Join(root, bad, "config"), nil); err == nil {
			t.Fatal("accepted Git metadata path")
		}
	}
	path := filepath.Join(root, "reports", "result.md")
	for _, text := range []string{"first", "second"} {
		if err := WriteFile(path, []byte(text)); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != text {
			t.Fatal("incorrect output")
		}
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Fatal("temporary file left behind")
	}
}
