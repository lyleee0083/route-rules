package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestCompilerInventory(t *testing.T) {
	const root = "sing-box-1.2.3-beta.4-linux-amd64"
	for _, tc := range []struct {
		name  string
		extra string
		kind  byte
		ok    bool
	}{
		{"library", root + "/libcronet.so", tar.TypeReg, true},
		{"traversal", root + "/../sing-box", tar.TypeReg, false},
		{"unexpected root", "different/LICENSE", tar.TypeReg, false},
		{"collision", root + "/sing-box", tar.TypeReg, false},
		{"case", root + "/Sing-Box", tar.TypeReg, false},
		{"link", root + "/LICENSE", tar.TypeSymlink, false},
		{"hard link", root + "/libcronet.so", tar.TypeLink, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := tar.NewWriter(&buf)
			for _, h := range []*tar.Header{
				{Name: root + "/", Typeflag: tar.TypeDir},
				{Name: root + "/sing-box", Typeflag: tar.TypeReg},
				{Name: tc.extra, Typeflag: tc.kind},
			} {
				if h.Typeflag == tar.TypeReg {
					h.Size = 1
				}
				if err := w.WriteHeader(h); err != nil {
					t.Fatal(err)
				}
				if h.Size > 0 {
					if _, err := w.Write([]byte("x")); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			b, err := compiler(buf.Bytes(), root)
			if (err == nil) != tc.ok || (tc.ok && string(b) != "x") {
				t.Fatalf("unexpected compiler check: %v", err)
			}
		})
	}
}

func TestVerifyBeforeUnpacking(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "tool.gz"), filepath.Join(dir, "tool")
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Name = "../unexpected"
	if _, err := w.Write([]byte("tool")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	const alpha = "alpha-abcdef0"
	digest := fmt.Sprintf("%x", sha256.Sum256(b.Bytes()))
	if unpack(src, "wrong", alpha, dst) == nil || unpack(src, digest, "1.2.3-beta.4", dst) == nil {
		t.Fatal("accepted wrong digest or archive format")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("invalid archive produced output")
	}
	if err := unpack(src, digest, alpha, dst); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "tool" {
		t.Fatal("output mismatch")
	}
	if unpack(src, digest, alpha, dst) == nil {
		t.Fatal("replaced existing output")
	}
}
