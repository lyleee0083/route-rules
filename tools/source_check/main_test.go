package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyPinnedBlob(t *testing.T) {
	root := t.TempDir()
	data := []byte("payload\n")
	if err := os.WriteFile(filepath.Join(root, "file"), data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(append([]byte(fmt.Sprintf("blob %d\x00", len(data))), data...))
	src := source{"owner/repo", "0123456789012345678901234567890123456789", "path", "file"}
	for _, tc := range []struct {
		name string
		sha  string
		code int
		ok   bool
	}{
		{"match", fmt.Sprintf("%x", sum), 200, true},
		{"different blob", fmt.Sprintf("%040d", 0), 200, false},
		{"missing commit", "", 404, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/repos/owner/repo/contents/path" || r.URL.Query().Get("ref") != src.revision {
					t.Error("request did not use the pinned commit")
				}
				if r.Header.Get("Authorization") != "Bearer test-token" {
					t.Error("missing authorization")
				}
				w.WriteHeader(tc.code)
				fmt.Fprintf(w, `{"type":"file","sha":%q,"size":%d}`, tc.sha, len(data))
			}))
			defer server.Close()
			err := verify(server.Client(), server.URL, "test-token", root, src)
			if (err == nil) != tc.ok {
				t.Fatalf("verify: %v", err)
			}
		})
	}
}

func TestVerifyRelease(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "loyal_soldier")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	digests := make(map[string]string)
	for name, local := range map[string]string{"geoip.dat": "geo_ip.dat", "geosite.dat": "geo_site.dat"} {
		data := []byte(name)
		if err := os.WriteFile(filepath.Join(dir, local), data, 0600); err != nil {
			t.Fatal(err)
		}
		digests[name] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	record, err := json.Marshal(map[string]any{"tag": "202612250103", "sha256": digests})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release.json"), record, 0600); err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{true, false} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/Loyalsoldier/v2ray-rules-dat/releases/tags/202612250103" {
				t.Error("unexpected release request")
			}
			digest := digests["geoip.dat"]
			if !valid {
				digest = fmt.Sprintf("%064d", 0)
			}
			fmt.Fprintf(w, `{"tag_name":"202612250103","draft":false,"assets":[{"name":"geoip.dat","state":"uploaded","digest":"sha256:%s"},{"name":"geosite.dat","state":"uploaded","digest":"sha256:%s"}]}`, digest, digests["geosite.dat"])
		}))
		err := verifyRelease(server.Client(), server.URL, "", root)
		server.Close()
		if (err == nil) != valid {
			t.Fatalf("valid=%v: %v", valid, err)
		}
	}
}
