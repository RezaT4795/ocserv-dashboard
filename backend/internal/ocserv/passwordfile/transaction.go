package passwordfile

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/filelock"
)

// ErrDurabilityUncertain means the rename succeeded, but syncing its parent
// directory failed. Callers must reconcile the live state before retrying.
var ErrDurabilityUncertain = errors.New(
	"password file replaced but directory sync failed",
)

// Apply runs a mutation on an isolated candidate, validates the requested
// change and publishes the candidate atomically under a stable file lock.
func Apply(
	path string,
	change Change,
	mutate func(candidatePath string) error,
) error {
	if !validUsername(change.Username) || mutate == nil {
		return fmt.Errorf("invalid password mutation")
	}

	switch change.Operation {
	case Upsert, Lock, Unlock, Delete:
	default:
		return fmt.Errorf("unsupported password operation")
	}

	return applyTransaction(path, func(candidate string, before map[string]record) error {
		if _, exists := before[change.Username]; !exists &&
			(change.Operation == Lock || change.Operation == Unlock) {
			return fmt.Errorf("account not found in password file")
		}

		return mutate(candidate)
	}, func(before, after map[string]record) error {
		return validateTransition(before, after, change)
	})
}

// applyTransaction shares the same lock, staging, validation and publication
// path for single-account changes and batch changes.
func applyTransaction(
	path string,
	mutate func(candidate string, before map[string]record) error,
	validate func(before, after map[string]record) error,
) error {
	path = filepath.Clean(path)
	dir := filepath.Dir(path)

	lockPath := filepath.Join(
		dir,
		"."+filepath.Base(path)+".lock",
	)

	return filelock.With(lockPath, func() error {
		original, originalInfo, err := readRegular(path)
		if err != nil {
			return fmt.Errorf("read live password file: %w", err)
		}

		before, err := parseRecords(original)
		if err != nil {
			return fmt.Errorf("validate live password file: %w", err)
		}

		workDir, err := os.MkdirTemp(dir, ".ocpasswd-txn-*")
		if err != nil {
			return fmt.Errorf(
				"create password transaction directory: %w", err,
			)
		}
		defer os.RemoveAll(workDir)

		candidate := filepath.Join(
			workDir,
			filepath.Base(path),
		)

		if err := os.WriteFile(
			candidate,
			original,
			0600,
		); err != nil {
			return fmt.Errorf("stage password file: %w", err)
		}

		if err := mutate(candidate, before); err != nil {
			return fmt.Errorf("mutate password candidate: %w", err)
		}

		content, _, err := readRegular(candidate)
		if err != nil {
			return fmt.Errorf("read password candidate: %w", err)
		}

		after, err := parseRecords(content)
		if err != nil {
			return fmt.Errorf("validate password candidate: %w", err)
		}

		if err := validate(before, after); err != nil {
			return fmt.Errorf("validate password change: %w", err)
		}

		// Best-effort detection of writers which do not participate in our lock.
		current, currentInfo, err := readRegular(path)
		if err != nil {
			return fmt.Errorf("recheck live password file: %w", err)
		}

		if !os.SameFile(originalInfo, currentInfo) ||
			originalInfo.Mode() != currentInfo.Mode() ||
			!bytes.Equal(original, current) {
			return fmt.Errorf(
				"live password file changed during transaction",
			)
		}

		if bytes.Equal(original, content) {
			return nil
		}

		if err := prepareCandidate(candidate, originalInfo); err != nil {
			return err
		}

		parent, err := os.Open(dir)
		if err != nil {
			return fmt.Errorf("open password directory: %w", err)
		}
		defer parent.Close()

		if err := os.Rename(candidate, path); err != nil {
			return fmt.Errorf("replace live password file: %w", err)
		}

		if err := parent.Sync(); err != nil {
			return fmt.Errorf("%w: %w", ErrDurabilityUncertain, err)
		}

		return nil
	})
}

func readRegular(path string) ([]byte, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf(
			"password path is not a regular file",
		)
	}

	content, err := os.ReadFile(path)

	return content, info, err
}

func prepareCandidate(path string, original os.FileInfo) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open password candidate: %w", err)
	}
	defer file.Close()

	candidate, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat password candidate: %w", err)
	}

	owner, ok := original.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("read original password file ownership")
	}

	currentOwner, ok := candidate.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("read candidate password file ownership")
	}

	if owner.Uid != currentOwner.Uid ||
		owner.Gid != currentOwner.Gid {
		if err := file.Chown(
			int(owner.Uid),
			int(owner.Gid),
		); err != nil {
			return fmt.Errorf(
				"preserve password file ownership: %w", err,
			)
		}
	}

	if err := file.Chmod(original.Mode().Perm()); err != nil {
		return fmt.Errorf(
			"preserve password file permissions: %w", err,
		)
	}

	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync password candidate: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("close password candidate: %w", err)
	}

	return nil
}
