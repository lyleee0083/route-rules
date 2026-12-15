package pathcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CheckDirectory requires every component of path to be a real directory.
func CheckDirectory(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	current := filepath.VolumeName(absolute) + string(os.PathSeparator)
	remainder := strings.TrimPrefix(absolute, current)
	for _, part := range strings.Split(remainder, string(os.PathSeparator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("directory path contains a symbolic link at %q", current)
		}
		if !info.IsDir() {
			return fmt.Errorf("directory path component %q is not a directory", current)
		}
	}
	return nil
}
