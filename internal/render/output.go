package render

import (
	"fmt"
	"os"
	"path/filepath"
)

// WriteFileAtomic writes data to a temporary file in the target directory and atomically renames it to targetPath.
func WriteFileAtomic(targetPath string, data []byte) error {
	dir := filepath.Dir(targetPath)
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("output directory %q is not accessible: %w", dir, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("output parent %q is not a directory", dir)
	}

	tmp, err := os.CreateTemp(dir, ".pkg-assess-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary output file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary output file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary output file: %w", err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("atomically move output to %q: %w", targetPath, err)
	}
	cleanup = false
	return nil
}
