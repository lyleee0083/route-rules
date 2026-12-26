package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotZIP(t *testing.T) {
	for _, tc := range []struct {
		name, payload string
		mode          os.FileMode
		ok            bool
	}{
		{"valid", "data/source.txt", 0644, true},
		{"digest", "data/source.txt", 0644, false},
		{"docs", "data/source.txt", 0644, false},
		{"duplicate", "records/README.md", 0644, false},
		{"missing", "", 0644, false},
		{"case", "data/Source.txt", 0644, false},
		{"link", "data/source.txt", os.ModeSymlink | 0777, false},
		{"escape", "../source.txt", 0644, false},
		{"git", "data/.git/config", 0644, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := makeArtifact(t)
			writeArtifactFile(t, source, "records/README.md", "docs")
			writeArtifactFile(t, source, "data/source.txt", "old")
			download := t.TempDir()
			root := filepath.Join(t.TempDir(), "output")
			var b bytes.Buffer
			w := zip.NewWriter(&b)
			for _, name := range []string{"records/README.md", tc.payload} {
				if name == "" {
					continue
				}
				h := &zip.FileHeader{Name: name}
				content := "new"
				if name == "records/README.md" && tc.name != "docs" {
					content = "docs"
				}
				h.SetMode(0644)
				if name == tc.payload {
					h.SetMode(tc.mode)
				}
				f, err := w.CreateHeader(h)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.Write([]byte(content)); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(download, "snapshots.zip"), b.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			digest := fmt.Sprintf("%x", sha256.Sum256(b.Bytes()))
			if tc.name == "digest" {
				digest = "incorrect"
			}
			err := unpackSnapshots(download, digest, root, source)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
			if !tc.ok {
				if _, err := os.Lstat(root); !os.IsNotExist(err) {
					t.Fatal("left partial output")
				}
				return
			}
			if got, err := os.ReadFile(filepath.Join(root, tc.payload)); err != nil || string(got) != "new" {
				t.Fatal("wrong snapshot")
			}
			if unpackSnapshots(download, digest, root, source) == nil {
				t.Fatal("overwrote existing directory")
			}
		})
	}
}

func TestSnapshotZIPRequiresProvenance(t *testing.T) {
	for _, args := range [][2]string{{"", ""}, {"", "digest"}, {"download", ""}} {
		err := unpackSnapshots(args[0], args[1], "output", "upstream")
		if err == nil || err.Error() != "provide both -download-dir and -sha256" {
			t.Fatalf("unexpected missing input diagnostic: %v", err)
		}
	}
}
