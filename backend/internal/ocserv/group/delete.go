package group

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/passwordfile"
)

// DeleteGroupFiles resets credentials' group assignments and removes the old
// group configuration and its inherited per-user links. Each completed step
// can be retried if a later step fails.
func DeleteGroupFiles(passwordPath, groupDir, userDir, name string) error {
	if name == "" || name == "." || name == ".." ||
		filepath.IsAbs(name) || filepath.Base(name) != name ||
		name == "*" || name == "defaults" {
		return fmt.Errorf("invalid group name for deletion")
	}

	groupPath, err := filepath.Abs(filepath.Join(groupDir, name))
	if err != nil {
		return err
	}

	info, err := os.Lstat(groupPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect group configuration: %w", err)
	}

	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("group configuration is not a regular file")
	}

	if err := passwordfile.ResetGroup(passwordPath, name); err != nil {
		return fmt.Errorf("reset password group assignments: %w", err)
	}

	// Also sync on a no-op retry, so a previously published password
	// mutation with uncertain directory durability can be reconciled.
	if err := syncGroupDirectory(filepath.Dir(passwordPath)); err != nil {
		return fmt.Errorf("sync password directory: %w", err)
	}

	if err := removeGroupLinks(userDir, groupPath); err != nil {
		return fmt.Errorf("remove inherited group configuration: %w", err)
	}

	if err := os.Remove(groupPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove group configuration: %w", err)
	}

	if err := syncGroupDirectory(filepath.Dir(groupPath)); err != nil {
		return fmt.Errorf("sync group configuration directory: %w", err)
	}

	return nil
}

// removeGroupLinks removes only symlinks that point directly at groupPath.
// Custom per-user configuration files and links to other groups are untouched.
func removeGroupLinks(userDir, groupPath string) error {
	userDir, err := filepath.Abs(userDir)
	if err != nil {
		return err
	}

	entries, err := os.ReadDir(userDir)
	if os.IsNotExist(err) {
		return nil
	}

	if err != nil {
		return err
	}

	for _, entry := range entries {
		path := filepath.Join(userDir, entry.Name())

		info, err := entry.Info()
		if os.IsNotExist(err) {
			continue
		}

		if err != nil {
			return err
		}

		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}

		target, err := os.Readlink(path)
		if os.IsNotExist(err) {
			continue
		}

		if err != nil {
			return err
		}

		if !filepath.IsAbs(target) {
			target = filepath.Join(userDir, target)
		}

		if filepath.Clean(target) != groupPath {
			continue
		}

		// Best-effort detection of a concurrent replacement before unlinking.
		current, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}

		if err != nil {
			return err
		}

		if !os.SameFile(info, current) {
			return fmt.Errorf("user configuration changed during group cleanup")
		}

		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}

	return syncGroupDirectory(userDir)
}

func syncGroupDirectory(path string) error {
	dir, err := os.Open(path)

	if os.IsNotExist(err) {
		return nil
	}

	if err != nil {
		return err
	}

	defer dir.Close()

	return dir.Sync()
}
