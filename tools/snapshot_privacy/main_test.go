package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckRejectsCredentialsWithoutReportingThem(t *testing.T) {
	for _, secret := range []string{
		"-----BEGIN RSA PRIVATE KEY-----",
		"ghp_" + strings.Repeat("a", 30),
		"https://user:password@example.org/list",
		"https://example.org/sub?token=private-value",
	} {
		t.Run(secret[:4], func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "source.txt"), []byte(secret), 0600); err != nil {
				t.Fatal(err)
			}
			err := check(root)
			if err == nil || strings.Contains(err.Error(), secret) {
				t.Fatalf("expected redacted failure, got %v", err)
			}
		})
	}
}

func TestCheckAcceptsOrdinaryDataAndRejectsLinks(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "source.txt"), []byte("https://example.org/list.yaml\n192.0.2.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("source.txt", filepath.Join(root, "link")); err != nil {
		t.Skip(err)
	}
	if err := check(root); err == nil {
		t.Fatal("accepted a symbolic link")
	}
}
