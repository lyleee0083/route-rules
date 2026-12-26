package pathcheck

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EnsureDirectory creates missing components only after checking their parents.
func EnsureDirectory(path string) error {
	return inspectDirectory(path, true)
}

func protected(part string) bool {
	return strings.EqualFold(part, ".git") || strings.EqualFold(part, "git~1")
}

// WriteFile publishes complete output by replacing a directory entry. Never
// truncate an existing inode, which may also be referenced by a hard link.
func WriteFile(path string, data []byte) error {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if protected(filepath.Base(path)) {
		return fmt.Errorf("refusing to replace Git metadata at %q", path)
	}
	if err := EnsureDirectory(dir); err != nil {
		return err
	}
	mode := os.FileMode(0644)
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if !info.Mode().IsRegular() {
			return fmt.Errorf("output must be a regular file: %q", path)
		}
		mode = info.Mode().Perm()
	case !errors.Is(err, os.ErrNotExist):
		return err
	}

	tmp, err := os.CreateTemp(dir, "output_*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	if writeErr == nil {
		writeErr = tmp.Chmod(mode)
	}
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
