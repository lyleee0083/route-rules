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

func TestCheckRejectsPrivateTextInClangSnapshots(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		ok   bool
	}{
		{"prefixes", "192.0.2.0/24\n198.51.100.0/24\n", true},
		{"signed URL in comment", "192.0.2.0/24\n# https://example.org/sub?sig=synthetic_private_value\n", false},
		{"private text in comment", "192.0.2.0/24\n# synthetic private text\n", false},
		{"IPv6", "2001:db8::/32\n", false},
		{"empty", "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "clang")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "all_cn.txt"), []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			err := check(root)
			if (err == nil) != tc.ok || (err != nil && strings.Contains(err.Error(), "synthetic")) {
				t.Fatalf("unexpected redacted result: %v", err)
			}
		})
	}
}

func TestCheckRejectsSignedURLParameters(t *testing.T) {
	for _, input := range []string{
		"https://example.org/sub?sig=synthetic_private_value",
		"https://example.org/sub?X-Amz-Signature=synthetic_private_value",
		`{"url":"https://example.org/sub\u003fsignature\u003dsynthetic_private_value"}`,
		`{"url":"https://example.org/sub?x=1\u0026sig=synthetic_private_value"}`,
	} {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "source.txt"), []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		if err := check(root); err == nil || strings.Contains(err.Error(), "synthetic_private_value") {
			t.Fatalf("expected redacted failure, got %v", err)
		}
	}
}

func TestReviewedFilterOperands(t *testing.T) {
	for _, line := range []string{"||example.org/path?token=$script", "?key=*&other=1"} {
		if hasSensitiveParameter([]byte(line), true) || !hasSensitiveParameter([]byte(line), false) {
			t.Fatal("filter exception applied outside its scope")
		}
	}
}

func TestFilterFileCannotHideCredentials(t *testing.T) {
	root := filepath.Join(t.TempDir(), "217_heidai")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"! https://example.org/sub?token=synthetic", "||example.org/path?key=synthetic$all", "||example.org/path?token=$script=synthetic", "@@||example.org^?token=synthetic*", "||example.org^?key=*&token=synthetic"} {
		if err := os.WriteFile(filepath.Join(root, "ad_block_filters.txt"), []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		if err := check(root); err == nil || strings.Contains(err.Error(), "synthetic") {
			t.Error("expected redacted rejection")
		}
	}
}
