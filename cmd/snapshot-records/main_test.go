package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeCIDRsSortsMasksAndDeduplicates(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.txt")
	output := filepath.Join(dir, "normalized.txt")
	if err := os.WriteFile(input, []byte("198.51.100.9/24\n192.0.2.0/24\n198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := normalizeCIDRs(input, output); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	want := "192.0.2.0/24\n198.51.100.0/24\n"
	if string(got) != want {
		t.Fatalf("normalized CIDRs = %q, want %q", got, want)
	}
}

func TestNormalizeCIDRsRejectsIPv6AndMalformedRows(t *testing.T) {
	for _, inputText := range []string{"2001:db8::/32\n", "not-a-cidr\n"} {
		t.Run(inputText, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "input.txt")
			output := filepath.Join(dir, "normalized.txt")
			if err := os.WriteFile(input, []byte(inputText), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := normalizeCIDRs(input, output); err == nil {
				t.Fatal("normalizeCIDRs unexpectedly accepted invalid input")
			}
		})
	}
}
