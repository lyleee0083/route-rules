package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/lyleee0083/route-rules/internal/path_check"
)

// Use the checkout's fixed inventory. A data refresh can replace payloads,
// but cannot add paths, remove records or edit either directory README.
func unpackSnapshots(download, digest, root, upstream string) error {
	if download == "" || digest == "" {
		return errors.New("provide both -download-dir and -sha256")
	}
	if err := pathcheck.CheckDirectory(download); err != nil {
		return err
	}
	files, err := os.ReadDir(download)
	if err != nil {
		return err
	}
	if len(files) != 1 {
		return errors.New("expected one downloaded ZIP")
	}
	f, err := pathcheck.OpenArchive(filepath.Join(download, files[0].Name()), digest)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	z, err := zip.NewReader(f, info.Size())
	if err != nil {
		return err
	}
	if len(z.File) > maxArtifactEntries {
		return errors.New("too many ZIP entries")
	}

	expected := make(map[string]bool)
	folded := make(map[string]string)
	for _, dir := range []string{"data", "records"} {
		if err := pathcheck.CheckDirectory(filepath.Join(upstream, dir)); err != nil {
			return err
		}
		err := fs.WalkDir(os.DirFS(upstream), dir, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() && !entry.Type().IsRegular() {
				return errors.New("unexpected checkout entry")
			}
			if err := checkPath(name, folded); err != nil {
				return err
			}
			expected[name] = entry.IsDir()
			return nil
		})
		if err != nil {
			return err
		}
	}
	seen := make(map[string]bool)
	var total uint64
	for _, entry := range z.File {
		name := strings.TrimSuffix(entry.Name, "/")
		dir, ok := expected[name]
		if !ok || seen[name] || !fs.ValidPath(name) || strings.Contains(name, "\\") ||
			dir != entry.Mode().IsDir() || dir != strings.HasSuffix(entry.Name, "/") ||
			(!dir && !entry.Mode().IsRegular()) {
			return errors.New("unexpected, duplicate or non-regular ZIP entry")
		}
		seen[name] = true
		if entry.UncompressedSize64 > maxArtifactFileSize || (dir && entry.UncompressedSize64 != 0) {
			return errors.New("invalid ZIP entry size")
		}
		total += entry.UncompressedSize64
		if total > maxArtifactSize {
			return errors.New("ZIP contents exceed artifact limit")
		}
	}
	for name, dir := range expected {
		if !dir && !seen[name] {
			return fmt.Errorf("missing ZIP entry %q", name)
		}
	}

	if err := pathcheck.CheckDirectory(filepath.Dir(root)); err != nil {
		return err
	}
	if err := os.Mkdir(root, 0700); err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(root)
		}
	}()
	for _, entry := range z.File {
		if entry.Mode().IsDir() {
			continue
		}
		r, err := entry.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(r, int64(entry.UncompressedSize64)+1))
		if err = errors.Join(err, r.Close()); err != nil || uint64(len(data)) != entry.UncompressedSize64 {
			return errors.New("invalid ZIP payload")
		}
		name := filepath.FromSlash(entry.Name)
		if filepath.Base(name) == "README.md" {
			want, err := os.ReadFile(filepath.Join(upstream, name))
			if err != nil || !bytes.Equal(data, want) {
				return errors.New("artifact changed upstream documentation")
			}
		}
		if err := pathcheck.WriteFile(filepath.Join(root, name), data); err != nil {
			return err
		}
	}
	if err := validateArtifact(root); err != nil {
		return err
	}
	complete = true
	return nil
}
