package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyBeforeUnpacking(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "mihomo.gz"), filepath.Join(dir, "mihomo")
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Name = "../unexpected"
	if _, err := w.Write([]byte("mihomo-binary")); err != nil {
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
	if unpack(src, "wrong", alpha, dst) == nil || unpack(src, digest, "v1.19.35", dst) == nil {
		t.Fatal("accepted wrong digest or version")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("invalid archive produced output")
	}
	if err := unpack(src, digest, alpha, dst); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "mihomo-binary" {
		t.Fatal("output mismatch")
	}
	if unpack(src, digest, alpha, dst) == nil {
		t.Fatal("replaced existing output")
	}
}
