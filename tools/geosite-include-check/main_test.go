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
