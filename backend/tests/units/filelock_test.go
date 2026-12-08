package units

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/filelock"
)

func TestWithFileLockSerializesConcurrentCallers(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "certificate.lock")

	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstDone := make(chan error, 1)

	go func() {
		firstDone <- filelock.With(lockPath, func() error {
			close(firstEntered)
			<-releaseFirst
			return nil
		})
	}()

	<-firstEntered

	secondEntered := make(chan struct{})
	secondDone := make(chan error, 1)

	go func() {
		secondDone <- filelock.With(lockPath, func() error {
			close(secondEntered)
			return nil
		})
	}()

	select {
	case <-secondEntered:
		t.Fatal("second caller entered while first caller still held the lock")
	case <-time.After(100 * time.Millisecond):
	}

	close(releaseFirst)

	if err := <-firstDone; err != nil {
		t.Fatalf("first caller failed: %v", err)
	}

	select {
	case <-secondEntered:
	case <-time.After(time.Second):
		t.Fatal("second caller did not enter after first caller released the lock")
	}

	if err := <-secondDone; err != nil {
		t.Fatalf("second caller failed: %v", err)
	}
}

func TestWithFileLockReleasesLockAfterCallbackError(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "certificate.lock")
	expectedErr := errors.New("expected failure")

	err := filelock.With(lockPath, func() error {
		return expectedErr
	})
	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected callback error, got %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- filelock.With(lockPath, func() error {
			return nil
		})
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second lock failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("lock was not released after callback error")
	}
}

func TestWithFileLockSerializesAcrossProcesses(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "certificate.lock")
	readyPath := filepath.Join(t.TempDir(), "first-ready")
	releasePath := filepath.Join(t.TempDir(), "release-first")
	secondEnteredPath := filepath.Join(t.TempDir(), "second-entered")

	first := exec.Command(
		os.Args[0],
		"-test.run=^TestFileLockHelperProcess$",
	)
	first.Env = append(
		os.Environ(),
		"OCSERV_FILE_LOCK_HELPER=1",
		"OCSERV_FILE_LOCK_MODE=hold",
		"OCSERV_FILE_LOCK_PATH="+lockPath,
		"OCSERV_FILE_LOCK_READY="+readyPath,
		"OCSERV_FILE_LOCK_RELEASE="+releasePath,
	)

	if err := first.Start(); err != nil {
		t.Fatalf("start first lock process: %v", err)
	}
	defer func() {
		if first.Process != nil {
			_ = first.Process.Kill()
		}
	}()

	waitForTestFile(t, readyPath)

	second := exec.Command(
		os.Args[0],
		"-test.run=^TestFileLockHelperProcess$",
	)
	second.Env = append(
		os.Environ(),
		"OCSERV_FILE_LOCK_HELPER=1",
		"OCSERV_FILE_LOCK_MODE=enter",
		"OCSERV_FILE_LOCK_PATH="+lockPath,
		"OCSERV_FILE_LOCK_ENTERED="+secondEnteredPath,
	)

	if err := second.Start(); err != nil {
		t.Fatalf("start second lock process: %v", err)
	}
	defer func() {
		if second.Process != nil {
			_ = second.Process.Kill()
		}
	}()

	time.Sleep(100 * time.Millisecond)

	if _, err := os.Stat(secondEnteredPath); err == nil {
		t.Fatal("second process entered while first process held the lock")
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat second process marker: %v", err)
	}

	if err := os.WriteFile(releasePath, []byte("release"), 0600); err != nil {
		t.Fatalf("release first lock process: %v", err)
	}

	if err := first.Wait(); err != nil {
		t.Fatalf("first lock process failed: %v", err)
	}

	if err := second.Wait(); err != nil {
		t.Fatalf("second lock process failed: %v", err)
	}

	if _, err := os.Stat(secondEnteredPath); err != nil {
		t.Fatalf("second process never entered after lock release: %v", err)
	}
}

func TestFileLockHelperProcess(t *testing.T) {
	if os.Getenv("OCSERV_FILE_LOCK_HELPER") != "1" {
		return
	}

	lockPath := os.Getenv("OCSERV_FILE_LOCK_PATH")

	err := filelock.With(lockPath, func() error {
		switch os.Getenv("OCSERV_FILE_LOCK_MODE") {
		case "hold":
			readyPath := os.Getenv("OCSERV_FILE_LOCK_READY")
			releasePath := os.Getenv("OCSERV_FILE_LOCK_RELEASE")

			if err := os.WriteFile(readyPath, []byte("ready"), 0600); err != nil {
				return err
			}

			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(releasePath); err == nil {
					return nil
				} else if !os.IsNotExist(err) {
					return err
				}

				if time.Now().After(deadline) {
					return errors.New("timed out waiting for lock release")
				}

				time.Sleep(10 * time.Millisecond)
			}

		case "enter":
			return os.WriteFile(
				os.Getenv("OCSERV_FILE_LOCK_ENTERED"),
				[]byte("entered"),
				0600,
			)

		default:
			return errors.New("unknown file lock helper mode")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func waitForTestFile(t *testing.T, path string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !os.IsNotExist(err) {
			t.Fatalf("stat test marker: %v", err)
		}

		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", path)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

func TestWithFileLockDoesNotExecuteCallbackOnLockFailure(t *testing.T) {
	dir := t.TempDir()

	notDirectory := filepath.Join(dir, "not-a-directory")

	if err := os.WriteFile(
		notDirectory,
		[]byte("file"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	lockPath := filepath.Join(notDirectory, "test.lock")

	called := false

	err := filelock.With(lockPath, func() error {
		called = true
		return nil
	})

	if err == nil {
		t.Fatal("expected lock acquisition failure")
	}

	if called {
		t.Fatal("callback executed without acquiring the lock")
	}
}
