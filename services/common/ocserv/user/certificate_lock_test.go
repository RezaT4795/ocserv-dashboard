package user

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestWithFileLockSerializesConcurrentCallers(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "certificate.lock")

	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstDone := make(chan error, 1)

	go func() {
		firstDone <- withFileLock(lockPath, func() error {
			close(firstEntered)
			<-releaseFirst
			return nil
		})
	}()

	<-firstEntered

	secondEntered := make(chan struct{})
	secondDone := make(chan error, 1)

	go func() {
		secondDone <- withFileLock(lockPath, func() error {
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

	err := withFileLock(lockPath, func() error {
		return expectedErr
	})
	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected callback error, got %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- withFileLock(lockPath, func() error {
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
