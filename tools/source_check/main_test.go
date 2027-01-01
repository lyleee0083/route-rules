package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
				if r.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
					t.Error("unexpected REST API version")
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
	record, err := json.Marshal(map[string]any{"tag": "202612250103", "sha256": digests}, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release.json"), record, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		prerelease bool
		badDigest  bool
		wantValid  bool
	}{
		{"valid", false, false, true},
		{"bad digest", false, true, false},
		{"prerelease", true, false, false},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/repos/Loyalsoldier/v2ray-rules-dat/releases/tags/202612250103" {
				t.Error("unexpected release request")
			}
			digest := digests["geoip.dat"]
			if tc.badDigest {
				digest = fmt.Sprintf("%064d", 0)
			}
			fmt.Fprintf(w, `{"tag_name":"202612250103","draft":false,"prerelease":%t,"assets":[{"name":"geoip.dat","state":"uploaded","digest":"sha256:%s"},{"name":"geosite.dat","state":"uploaded","digest":"sha256:%s"}]}`, tc.prerelease, digest, digests["geosite.dat"])
		}))
		err := verifyRelease(server.Client(), server.URL, "", root)
		server.Close()
		if (err == nil) != tc.wantValid {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

func TestVerifyToolReleases(t *testing.T) {
	versions := map[string]string{"sing-box": "1.15.0-beta.6", "mihomo": "alpha-500a0d7"}
	digests := map[string]string{"sing-box": fmt.Sprintf("%064d", 1), "mihomo": fmt.Sprintf("%064d", 2)}
	for _, tc := range []struct {
		name      string
		tool      string
		change    string
		wantValid bool
	}{
		{"matching releases", "", "", true},
		{"sing-box digest", "sing-box", "digest", false},
		{"mihomo digest", "mihomo", "digest", false},
		{"rotated alpha", "mihomo", "name", false},
		{"duplicate asset", "mihomo", "duplicate", false},
		{"multiple alpha assets", "mihomo", "ambiguous", false},
		{"unpublished asset", "sing-box", "state", false},
		{"draft release", "mihomo", "draft", false},
		{"stable release", "sing-box", "stable", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var tool, tag, asset string
				switch r.URL.Path {
				case "/repos/SagerNet/sing-box/releases/tags/v1.15.0-beta.6":
					tool, tag, asset = "sing-box", "v1.15.0-beta.6", "sing-box-1.15.0-beta.6-linux-amd64.tar.gz"
				case "/repos/MetaCubeX/mihomo/releases/tags/Prerelease-Alpha":
					tool, tag, asset = "mihomo", "Prerelease-Alpha", "mihomo-linux-amd64-alpha-500a0d7.gz"
				default:
					t.Errorf("unexpected release path")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				entry := map[string]any{"name": asset, "state": "uploaded", "digest": "sha256:" + digests[tool]}
				release := map[string]any{"tag_name": tag, "draft": false, "prerelease": true}
				if tc.tool == tool {
					switch tc.change {
					case "digest":
						entry["digest"] = "sha256:" + fmt.Sprintf("%064d", 0)
					case "name":
						entry["name"] = "mihomo-linux-amd64-alpha-deadbee.gz"
					case "state":
						entry["state"] = "new"
					case "draft":
						release["draft"] = true
					case "stable":
						release["prerelease"] = false
					}
				}
				assets := []any{entry}
				if tc.tool == tool && tc.change == "duplicate" {
					assets = append(assets, entry)
				}
				if tc.tool == tool && tc.change == "ambiguous" {
					assets = append(assets, map[string]any{"name": "mihomo-linux-amd64-alpha-deadbee.gz"})
				}
				release["assets"] = assets
				if err := json.MarshalWrite(w, release, json.Deterministic(true)); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			err := verifyToolReleases(server.Client(), server.URL, "", versions, digests)
			if (err == nil) != tc.wantValid {
				t.Fatalf("verifyToolReleases: %v", err)
			}
		})
	}
}

func TestRejectAmbiguousMetadata(t *testing.T) {
	for _, data := range []string{`{"type":"file","type":"file"}`, `{"type":"file"} {}`, `{}` + strings.Repeat(" ", 4<<20)} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, data)
		}))
		err := getMetadata(server.Client(), server.URL, "", &blobMetadata{})
		server.Close()
		if err == nil {
			t.Errorf("accepted invalid metadata (%d bytes)", len(data))
		}
	}
}
