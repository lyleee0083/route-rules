package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadIncludesRejectsPathsOutsideDataDirectory(t *testing.T) {
	for _, category := range []string{
		"../outside",
		"/outside",
		"nested/../../outside",
		`nested\\outside`,
		"nested//category",
		"./category",
		"C:/outside",
	} {
		t.Run(category, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "category")
			if err := os.WriteFile(file, []byte("include: "+category+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := readIncludes(file); err == nil {
				t.Fatalf("readIncludes accepted unsafe category path %q", category)
			}
		})
	}
}

func TestReadIncludesAcceptsNestedCategoryPath(t *testing.T) {
	file := filepath.Join(t.TempDir(), "category")
	if err := os.WriteFile(file, []byte("include: vendor/category @ads\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := readIncludes(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].child != "vendor/category" || got[0].attributes != "@ads" {
		t.Fatalf("readIncludes() = %#v, want one vendor/category edge with @ads", got)
	}
}

func TestBuildSnapshotRejectsCategoryTraversal(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "data")
	if err := os.Mkdir(sourceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "outside"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := buildSnapshot(sourceDir, []string{"../outside"}, "revision"); err == nil {
		t.Fatal("buildSnapshot() accepted a mapped category outside the source directory")
	}
}

func TestBuildSnapshotRejectsSymlinkedCategoryPath(t *testing.T) {
	root := t.TempDir()
	sourceDir := filepath.Join(root, "data")
	outsideDir := filepath.Join(root, "outside")
	if err := os.MkdirAll(sourceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "category"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(sourceDir, "linked")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if _, err := buildSnapshot(sourceDir, []string{"linked/category"}, "revision"); err == nil {
		t.Fatal("buildSnapshot() followed a symlink outside the source directory")
	}
}

func TestBuildSnapshotRejectsSymlinkedSourceParent(t *testing.T) {
	root := t.TempDir()
	outsideDir := filepath.Join(root, "outside", "data")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "category"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	linkedRoot := filepath.Join(root, "linked-root")
	if err := os.Symlink(filepath.Join(root, "outside"), linkedRoot); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}

	if _, err := buildSnapshot(filepath.Join(linkedRoot, "data"), []string{"category"}, "revision"); err == nil {
		t.Fatal("buildSnapshot() followed a symlink in the source directory's parent path")
	}
}
