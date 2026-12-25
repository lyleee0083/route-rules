// Verify that pinned GitHub snapshots match the Git blobs at their recorded commits.
package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lyleee0083/route-rules/internal/path_check"
	"github.com/lyleee0083/route-rules/internal/policy"
	"github.com/lyleee0083/route-rules/internal/record_path"
)

var (
	commitPattern  = regexp.MustCompile(`^[a-f0-9]{40}$`)
	releasePattern = regexp.MustCompile(`^[0-9]{12}$`)
	digestPattern  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type source struct {
	repository string
	revision   string
	upstream   string
	local      string
}

type blobMetadata struct {
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

func main() {
	dataDir := flag.String("data-dir", "upstream/data", "Retained upstream snapshots")
	manifest := flag.String("manifest", "upstream/records/manifest.json", "Snapshot manifest")
	flag.Parse()
	if err := run(*dataDir, *manifest); err != nil {
		fmt.Fprintln(os.Stderr, "source-check:", err)
		os.Exit(1)
	}
}

func run(dataDir, manifest string) error {
	data, err := os.ReadFile(manifest)
	if err != nil {
		return err
	}
	var m struct {
		Revisions map[string]string `json:"source_revisions"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	if len(m.Revisions) != 2 || !commitPattern.MatchString(m.Revisions["217_heidai"]) ||
		!commitPattern.MatchString(m.Revisions["aether_sailor"]) {
		return fmt.Errorf("invalid pinned source revisions")
	}
	sources := []source{
		{"217heidai/adblockfilters", m.Revisions["217_heidai"], "adblocksingbox.srs", "217_heidai/ad_block_sing_box.srs"},
		{"Aethersailor/Custom_OpenClash_Rules", m.Revisions["aether_sailor"], "cfg/Custom_Clash_Full.ini", "aether_sailor/custom_clash_full.ini"},
	}
	for _, name := range policy.PayloadNames() {
		sources = append(sources, source{
			"Aethersailor/Custom_OpenClash_Rules", m.Revisions["aether_sailor"], "rule/" + name,
			"aether_sailor/rule/" + recordpath.PayloadSnapshotName(name),
		})
	}
	client := &http.Client{
		Timeout: 45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for _, src := range sources {
		if err := verify(client, "https://api.github.com", os.Getenv("GH_TOKEN"), dataDir, src); err != nil {
			return fmt.Errorf("%s at %s: %w", src.repository+"/"+src.upstream, src.revision, err)
		}
	}
	if err := verifyRelease(client, "https://api.github.com", os.Getenv("GH_TOKEN"), dataDir); err != nil {
		return fmt.Errorf("Loyalsoldier release: %w", err)
	}
	fmt.Printf("Verified %d snapshots against their pinned GitHub commits and both DAT files against their release.\n", len(sources))
	return nil
}

func verify(client *http.Client, base, token, dataDir string, src source) error {
	path := filepath.Join(dataDir, filepath.FromSlash(src.local))
	if err := pathcheck.CheckDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 96<<20 {
		return fmt.Errorf("snapshot is not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha1.New()
	fmt.Fprintf(hash, "blob %d\x00", info.Size())
	n, err := io.Copy(hash, io.LimitReader(f, (96<<20)+1))
	if err != nil || n != info.Size() {
		return fmt.Errorf("cannot hash snapshot")
	}
	blob := fmt.Sprintf("%x", hash.Sum(nil))
	endpoint := strings.TrimSuffix(base, "/") + "/repos/" + src.repository + "/contents/" + src.upstream +
		"?ref=" + url.QueryEscape(src.revision)
	var meta blobMetadata
	if err := getMetadata(client, endpoint, token, &meta); err != nil {
		return err
	}
	if meta.Type != "file" || !commitPattern.MatchString(meta.SHA) || meta.SHA != blob || meta.Size != info.Size() {
		return fmt.Errorf("snapshot differs from the pinned GitHub blob")
	}
	return nil
}

func getMetadata(client *http.Client, endpoint, token string, dst any) error {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("invalid GitHub request")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(dst); err != nil {
		return fmt.Errorf("invalid GitHub metadata")
	}
	return nil
}

func verifyRelease(client *http.Client, base, token, dataDir string) error {
	dir := filepath.Join(dataDir, "loyal_soldier")
	if err := pathcheck.CheckDirectory(dir); err != nil {
		return err
	}
	metadataPath := filepath.Join(dir, "release.json")
	info, err := os.Lstat(metadataPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return fmt.Errorf("invalid release record")
	}
	data, err := os.ReadFile(metadataPath)
	if err != nil {
		return err
	}
	var record struct {
		Tag    string            `json:"tag"`
		SHA256 map[string]string `json:"sha256"`
	}
	if err := json.Unmarshal(data, &record); err != nil || !releasePattern.MatchString(record.Tag) || len(record.SHA256) != 2 {
		return fmt.Errorf("invalid release record")
	}
	var release struct {
		Tag    string `json:"tag_name"`
		Draft  bool   `json:"draft"`
		Assets []struct {
			Name   string `json:"name"`
			State  string `json:"state"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	endpoint := strings.TrimSuffix(base, "/") + "/repos/Loyalsoldier/v2ray-rules-dat/releases/tags/" + record.Tag
	if err := getMetadata(client, endpoint, token, &release); err != nil {
		return err
	}
	if release.Tag != record.Tag || release.Draft {
		return fmt.Errorf("unexpected release")
	}
	for name, local := range map[string]string{"geoip.dat": "geo_ip.dat", "geosite.dat": "geo_site.dat"} {
		want := record.SHA256[name]
		if !digestPattern.MatchString(want) {
			return fmt.Errorf("invalid digest for %s", name)
		}
		count := 0
		for _, asset := range release.Assets {
			if asset.Name == name {
				count++
				if asset.State != "uploaded" || asset.Digest != "sha256:"+want {
					return fmt.Errorf("release digest differs for %s", name)
				}
			}
		}
		if count != 1 {
			return fmt.Errorf("expected one release asset for %s", name)
		}
		path := filepath.Join(dir, local)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 96<<20 {
			return fmt.Errorf("invalid snapshot for %s", name)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		hash := sha256.New()
		n, copyErr := io.Copy(hash, io.LimitReader(f, (96<<20)+1))
		closeErr := f.Close()
		if copyErr != nil || closeErr != nil || n != info.Size() || fmt.Sprintf("%x", hash.Sum(nil)) != want {
			return fmt.Errorf("snapshot digest differs for %s", name)
		}
	}
	return nil
}
