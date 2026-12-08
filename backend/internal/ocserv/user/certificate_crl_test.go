package user

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceCertificateCRLReplacesLiveFileAfterValidation(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "crl.pem")

	if err := os.WriteFile(livePath, []byte("old-crl"), 0644); err != nil {
		t.Fatal(err)
	}

	err := replaceCertificateCRL(
		dir,
		livePath,
		func(candidatePath string) error {
			return os.WriteFile(candidatePath, []byte("new-crl"), 0600)
		},
		func(candidatePath string) error {
			content, err := os.ReadFile(candidatePath)
			if err != nil {
				return err
			}
			if string(content) != "new-crl" {
				return errors.New("unexpected candidate content")
			}
			return nil
		},
	)
	if err != nil {
		t.Fatalf("replace CRL failed: %v", err)
	}

	content, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "new-crl" {
		t.Fatalf("expected new CRL, got %q", string(content))
	}

	info, err := os.Stat(livePath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("expected CRL permissions 0644, got %04o", info.Mode().Perm())
	}

	assertNoCRLCandidates(t, dir)
}

func TestReplaceCertificateCRLPreservesLiveFileOnGenerationFailure(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "crl.pem")

	oldContent := []byte("old-valid-crl")
	if err := os.WriteFile(livePath, oldContent, 0644); err != nil {
		t.Fatal(err)
	}

	expectedErr := errors.New("generation failed")

	err := replaceCertificateCRL(
		dir,
		livePath,
		func(candidatePath string) error {
			if err := os.WriteFile(candidatePath, []byte("partial-crl"), 0600); err != nil {
				return err
			}
			return expectedErr
		},
		func(string) error {
			t.Fatal("validation must not run after generation failure")
			return nil
		},
	)
	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected generation error, got %v", err)
	}

	content, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != string(oldContent) {
		t.Fatalf("live CRL changed after generation failure: %q", string(content))
	}

	assertNoCRLCandidates(t, dir)
}

func TestReplaceCertificateCRLPreservesLiveFileOnValidationFailure(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "crl.pem")

	oldContent := []byte("old-valid-crl")
	if err := os.WriteFile(livePath, oldContent, 0644); err != nil {
		t.Fatal(err)
	}

	expectedErr := errors.New("invalid CRL")

	err := replaceCertificateCRL(
		dir,
		livePath,
		func(candidatePath string) error {
			return os.WriteFile(candidatePath, []byte("invalid-new-crl"), 0600)
		},
		func(string) error {
			return expectedErr
		},
	)
	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected validation error, got %v", err)
	}

	content, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != string(oldContent) {
		t.Fatalf("live CRL changed after validation failure: %q", string(content))
	}

	assertNoCRLCandidates(t, dir)
}

func TestReplaceCertificateCRLPreservesLiveFileOnTempCreationFailure(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "crl.pem")

	oldContent := []byte("old-valid-crl")
	if err := os.WriteFile(livePath, oldContent, 0644); err != nil {
		t.Fatal(err)
	}

	notDirectory := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(notDirectory, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}

	err := replaceCertificateCRL(
		notDirectory,
		livePath,
		func(string) error {
			t.Fatal("generation must not run when candidate creation fails")
			return nil
		},
		func(string) error {
			t.Fatal("validation must not run when candidate creation fails")
			return nil
		},
	)
	if err == nil {
		t.Fatal("expected candidate creation failure")
	}

	content, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != string(oldContent) {
		t.Fatalf("live CRL changed after temp creation failure: %q", string(content))
	}
}

func assertNoCRLCandidates(t *testing.T, dir string) {
	t.Helper()

	matches, err := filepath.Glob(filepath.Join(dir, ".crl-candidate-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("CRL candidate files were not cleaned up: %v", matches)
	}
}

func TestRevokeCertificateFilesRetriesFailedCRLRebuild(t *testing.T) {
	root := t.TempDir()

	activeDir := filepath.Join(root, "active")
	suspendedDir := filepath.Join(root, "suspended")
	revokedPath := filepath.Join(root, "revoked.pem")

	dirs := []string{activeDir, suspendedDir}

	for i, dir := range dirs {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}

		content := []byte{byte('A' + i), '\n'}

		if err := os.WriteFile(
			filepath.Join(dir, "alice.cer"),
			content,
			0600,
		); err != nil {
			t.Fatal(err)
		}
	}

	rebuildErr := errors.New("CRL generation failed")
	rebuildCalls := 0

	rebuild := func() error {
		rebuildCalls++

		if rebuildCalls == 1 {
			return rebuildErr
		}

		return nil
	}

	err := revokeCertificateFiles(
		"alice",
		dirs,
		revokedPath,
		rebuild,
	)

	if !errors.Is(err, rebuildErr) {
		t.Fatalf(
			"first attempt error = %v, want %v",
			err,
			rebuildErr,
		)
	}

	for _, dir := range dirs {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf(
				"expected removed directory %s, stat error = %v",
				dir,
				err,
			)
		}
	}

	// On retry neither certificate directory exists, but the
	// revocation log remains. The CRL still needs to be regenerated.
	if err := revokeCertificateFiles(
		"alice",
		dirs,
		revokedPath,
		rebuild,
	); err != nil {
		t.Fatal(err)
	}

	if rebuildCalls != 2 {
		t.Fatalf("CRL rebuilds = %d, want 2", rebuildCalls)
	}

	content, err := os.ReadFile(revokedPath)
	if err != nil {
		t.Fatal(err)
	}

	if string(content) != "A\nB\n" {
		t.Fatalf(
			"unexpected revocation list after retry: %q",
			content,
		)
	}
}

func TestRevokeCertificateFilesSkipsEmptyRevocationList(t *testing.T) {
	root := t.TempDir()
	revokedPath := filepath.Join(root, "revoked.pem")

	if err := os.WriteFile(revokedPath, nil, 0600); err != nil {
		t.Fatal(err)
	}

	err := revokeCertificateFiles(
		"alice",
		[]string{filepath.Join(root, "missing")},
		revokedPath,
		func() error {
			t.Fatal(
				"empty revocation list should not trigger a CRL rebuild",
			)
			return nil
		},
	)

	if err != nil {
		t.Fatal(err)
	}
}
