package filelock

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// With acquires an exclusive cross-process lock for the duration of fn.
// The lock file must remain at a stable path and must not be removed.
func With(lockPath string, fn func() error) error {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return fmt.Errorf("create file lock directory: %w", err)
	}

	lockFile, err := os.OpenFile(
		lockPath,
		os.O_CREATE|os.O_RDWR,
		0600,
	)
	if err != nil {
		return fmt.Errorf("open file lock: %w", err)
	}
	defer lockFile.Close()

	if err := syscall.Flock(
		int(lockFile.Fd()),
		syscall.LOCK_EX,
	); err != nil {
		return fmt.Errorf("acquire file lock: %w", err)
	}

	defer func() {
		_ = syscall.Flock(
			int(lockFile.Fd()),
			syscall.LOCK_UN,
		)
	}()

	return fn()
}
