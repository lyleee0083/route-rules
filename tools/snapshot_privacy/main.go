// Check retained upstream files for common credential formats before publication.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/lyleee0083/route-rules/internal/clang_cidr"
	"github.com/lyleee0083/route-rules/internal/path_check"
)

var patterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"private key", regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`)},
	{"GitHub token", regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})`)},
	{"URL credentials", regexp.MustCompile(`(?i)https?://[^/[:space:]"'<>@]+@`)},
	{"sensitive URL parameter", regexp.MustCompile(`(?i)(?:[?&]|\\u0026|\\u003f)(?:token|access_token|auth|authorization|password|passwd|secret|api_key|apikey|key|uuid|sig|signature|x-amz-credential|x-amz-signature|x-goog-signature)(?:=|\\u003d)([^&#[:space:]"']+)`)},
}

var sensitiveParameter = regexp.MustCompile(`(?i)(?:[?&]|\\u0026|\\u003f)(?:token|access_token|auth|authorization|password|passwd|secret|api_key|apikey|key|uuid|sig|signature|x-amz-credential|x-amz-signature|x-goog-signature)(?:=|\\u003d)([^&#$[:space:]"']+)`)
var adguardURLRule = regexp.MustCompile(`^(?:@@)?\|\|[^\s]+\^`)

func main() {
	root := flag.String("root", "upstream", "Directory containing data and records")
	flag.Parse()
	if err := check(*root); err != nil {
		fmt.Fprintln(os.Stderr, "snapshot-privacy:", err)
		os.Exit(1)
	}
}

func check(root string) error {
	if err := pathcheck.CheckDirectory(root); err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symbolic links are not allowed: %s", path)
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() > 96<<20 {
			return fmt.Errorf("unsupported snapshot file: %s", path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if filepath.Base(filepath.Dir(path)) == "clang" {
			if _, err := clangcidr.Normalize(bytes.NewReader(data)); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
		for _, pattern := range patterns {
			if pattern.name == "sensitive URL parameter" && filepath.Base(path) == "ad_block_filters.txt" {
				if found, err := adguardParameterCredential(data); err != nil {
					return err
				} else if found {
					return fmt.Errorf("%s contains a possible %s", path, pattern.name)
				}
				continue
			}
			if pattern.re.Match(data) {
				// Never print the matching material.
				return fmt.Errorf("%s contains a possible %s", path, pattern.name)
			}
		}
		return nil
	})
}

// AdGuard URL rules describe request patterns, so short literal query values
// are filter operands rather than fetched URLs. Continue to reject long opaque
// values that could be embedded credentials.
func adguardParameterCredential(data []byte) (bool, error) {
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if !adguardURLRule.Match(line) {
			continue
		}
		for _, match := range sensitiveParameter.FindAllSubmatch(line, -1) {
			value := match[1]
			if len(value) >= 24 && !bytes.ContainsAny(value, "*$|") {
				return true, nil
			}
		}
	}
	return false, nil
}
