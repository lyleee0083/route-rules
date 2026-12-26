package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/lyleee0083/route-rules/internal/path_check"
)

const (
	maxArtifactEntries  = 256
	maxArtifactFileSize = 96 << 20
	maxArtifactSize     = 512 << 20
)

var safePathComponent = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func main() {
	root := flag.String("root", "work/upstream_artifact", "Downloaded upstream artifact directory")
	download := flag.String("download-dir", "", "Directory containing the unextracted snapshot ZIP")
	digest := flag.String("sha256", "", "Snapshot ZIP SHA-256 from the producing job")
	flag.Parse()

	if err := unpackSnapshots(*download, *digest, *root, "upstream"); err != nil {
		fmt.Fprintln(os.Stderr, "upstream-artifact-check:", err)
		os.Exit(1)
	}
}

func validateArtifact(root string) error {
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("inspect artifact root: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return errors.New("artifact root is not a regular directory")
	}

	if err := pathcheck.CheckDirectory(root); err != nil {
		return err
	}
	rootEntries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("read artifact root: %w", err)
	}
	if len(rootEntries) != 2 || rootEntries[0].Name() != "data" || rootEntries[1].Name() != "records" {
		return errors.New("artifact must contain exactly the data and records directories")
	}
	for _, name := range []string{"data", "records"} {
		info, err := os.Lstat(filepath.Join(root, name))
		if err != nil {
			return fmt.Errorf("inspect artifact %s directory: %w", name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("artifact %s path is not a regular directory", name)
		}
	}

	entryCount := 0
	var totalSize int64
	caseFoldedPaths := make(map[string]string)
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}

		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if err := checkPath(relative, caseFoldedPaths); err != nil {
			return err
		}

		entryCount++
		if entryCount > maxArtifactEntries {
			return fmt.Errorf("artifact has more than %d entries", maxArtifactEntries)
		}

		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("artifact contains a symbolic link: %q", relative)
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("artifact contains a special file: %q", relative)
		}
		if info.Size() < 0 || info.Size() > maxArtifactFileSize {
			return fmt.Errorf("artifact file %q exceeds the %d-byte limit", relative, maxArtifactFileSize)
		}
		totalSize += info.Size()
		if totalSize > maxArtifactSize {
			return fmt.Errorf("artifact exceeds the %d-byte total limit", maxArtifactSize)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("validate artifact entries: %w", err)
	}
	return nil
}

func checkPath(relative string, caseFoldedPaths map[string]string) error {
	parts := strings.Split(relative, "/")
	for _, part := range parts {
		if part == "." || part == ".." || strings.HasSuffix(part, ".") || !safePathComponent.MatchString(part) {
			return fmt.Errorf("artifact contains an unsafe path: %q", relative)
		}
		if isWindowsReservedComponent(part) {
			return fmt.Errorf("artifact contains a Windows-reserved path: %q", relative)
		}
		if strings.EqualFold(part, ".git") {
			return fmt.Errorf("artifact contains a reserved path: %q", relative)
		}
	}
	key := strings.ToLower(relative)
	if previous, exists := caseFoldedPaths[key]; exists && previous != relative {
		return fmt.Errorf("artifact paths collide by case: %q and %q", previous, relative)
	}
	caseFoldedPaths[key] = relative

	return nil
}

func isWindowsReservedComponent(part string) bool {
	stem, _, _ := strings.Cut(part, ".")
	stem = strings.ToUpper(stem)
	switch stem {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) {
		return stem[3] >= '1' && stem[3] <= '9'
	}
	return false
}
