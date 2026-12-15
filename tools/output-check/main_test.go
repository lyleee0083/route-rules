package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckOutboundTLSRequiresCertificateVerification(t *testing.T) {
	var insecure outboundSecurity
	insecure.Type = "anytls"
	insecure.Tag = "example-anytls"
	insecure.TLS.Insecure = true
	if err := checkOutboundTLS([]outboundSecurity{insecure}); err == nil {
		t.Fatal("checkOutboundTLS() accepted an outbound with certificate verification disabled")
	}

	var secure outboundSecurity
	secure.Type = "anytls"
	if err := checkOutboundTLS([]outboundSecurity{secure}); err != nil {
		t.Fatalf("checkOutboundTLS() rejected the secure default: %v", err)
	}
}

func TestCheckOutboundExamplesRejectsDisabledVerification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "examples.json")
	data := []byte(`{"outbounds":[{"type":"anytls","tag":"unsafe","tls":{"insecure":true}}]}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOutboundExamples(path); err == nil || !strings.Contains(err.Error(), "disables TLS certificate verification") {
		t.Fatalf("checkOutboundExamples() error = %v, want TLS verification error", err)
	}
}

func TestCheckOutboundExamplesRejectsEmptyOutbounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "examples.json")
	if err := os.WriteFile(path, []byte(`{"outbounds":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkOutboundExamples(path); err == nil || !strings.Contains(err.Error(), "no outbounds") {
		t.Fatalf("checkOutboundExamples() error = %v, want empty outbound error", err)
	}
}
