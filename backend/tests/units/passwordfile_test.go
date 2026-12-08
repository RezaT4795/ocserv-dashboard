package units

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/passwordfile"
)

const passwordFileHash = "$5$abcdefghijklmnop$" +
	"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func newPasswordFile(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "ocpasswd")

	if err := os.WriteFile(path, []byte(content), 0640); err != nil {
		t.Fatal(err)
	}

	return path
}

func assertPasswordFile(t *testing.T, path, expected string) {
	t.Helper()

	actual, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if string(actual) != expected {
		t.Fatal("unexpected password file contents")
	}

	candidates, err := filepath.Glob(
		filepath.Join(filepath.Dir(path), ".ocpasswd-txn-*"),
	)

	if err != nil || len(candidates) != 0 {
		t.Fatalf("password transaction directory not cleaned up: %v", err)
	}
}

func TestPasswordFileApplyAllowedChanges(t *testing.T) {
	h := passwordFileHash
	bob := "bob:group-b:" + h + "\n"

	tests := []struct {
		name      string
		before    string
		after     string
		operation passwordfile.Operation
	}{
		{
			"create",
			bob,
			bob + "alice:group-a:" + h + "\n",
			passwordfile.Upsert,
		},
		{
			"update",
			"alice:old-group:" + h + "\n" + bob,
			"alice:group-a:" + h + "\n" + bob,
			passwordfile.Upsert,
		},
		{
			"update locked",
			"alice:old-group:!" + h + "\n" + bob,
			"alice:group-a:!" + h + "\n" + bob,
			passwordfile.Upsert,
		},
		{
			"lock",
			"alice:group-a:" + h + "\n" + bob,
			"alice:group-a:!" + h + "\n" + bob,
			passwordfile.Lock,
		},
		{
			"unlock",
			"alice:group-a:!" + h + "\n" + bob,
			"alice:group-a:" + h + "\n" + bob,
			passwordfile.Unlock,
		},
		{
			"already locked",
			"alice:group-a:!" + h + "\n" + bob,
			"alice:group-a:!" + h + "\n" + bob,
			passwordfile.Lock,
		},
		{
			"delete",
			"alice:group-a:" + h + "\n" + bob,
			bob,
			passwordfile.Delete,
		},
		{
			"delete last",
			"alice:group-a:" + h + "\n",
			"",
			passwordfile.Delete,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := newPasswordFile(t, tc.before)

			original, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}

			err = passwordfile.Apply(
				path,
				passwordfile.Change{
					Username:  "alice",
					Operation: tc.operation,
					Group:     "group-a",
				},
				func(candidate string) error {
					current, err := os.ReadFile(path)
					if err != nil {
						return err
					}

					if string(current) != tc.before {
						return errors.New(
							"live file changed before commit",
						)
					}

					if err := os.WriteFile(
						candidate,
						[]byte(tc.after),
						0600,
					); err != nil {
						return err
					}

					return os.Chmod(candidate, 0600)
				},
			)

			if err != nil {
				t.Fatal(err)
			}

			assertPasswordFile(t, path, tc.after)

			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}

			if info.Mode().Perm() != original.Mode().Perm() {
				t.Fatal("original permissions were not preserved")
			}

			owner := original.Sys().(*syscall.Stat_t)
			actual := info.Sys().(*syscall.Stat_t)

			if owner.Uid != actual.Uid ||
				owner.Gid != actual.Gid {
				t.Fatal("original ownership was not preserved")
			}
		})
	}
}

func TestPasswordFileRejectsInvalidCandidate(t *testing.T) {
	h := passwordFileHash

	alice := "alice:group-a:" + h + "\n"
	bob := "bob:group-b:" + h + "\n"
	locked := "alice:group-a:!" + h + "\n"

	tests := map[string]string{
		"missing unrelated account": locked,
		"modified unrelated account": locked +
			"bob:other-group:" + h + "\n",
		"injected account": locked + bob +
			"eve:group-c:" + h + "\n",
		"duplicate account": locked + bob + bob,
		"incomplete line": locked +
			strings.TrimSuffix(bob, "\n"),
		"malformed record": locked + "broken\n",
		"truncated hash": locked +
			"bob:group-b:$5$salt$abc\n",
		"wrong target group": "alice:other-group:!" + h + "\n" + bob,
		"lock not applied":   alice + bob,
		"wrong target hash": "alice:group-a:!" +
			strings.Replace(h, "aaa", "bbb", 1) + "\n" + bob,
	}

	for name, candidate := range tests {
		t.Run(name, func(t *testing.T) {
			original := alice + bob
			path := newPasswordFile(t, original)

			err := passwordfile.Apply(
				path,
				passwordfile.Change{
					Username:  "alice",
					Operation: passwordfile.Lock,
				},
				func(path string) error {
					return os.WriteFile(
						path,
						[]byte(candidate),
						0600,
					)
				},
			)

			if err == nil {
				t.Fatal("invalid candidate was accepted")
			}

			assertPasswordFile(t, path, original)
		})
	}
}

func TestPasswordFileRejects4096ByteTruncation(t *testing.T) {
	var builder strings.Builder

	for i := 0; i < 78; i++ {
		fmt.Fprintf(
			&builder,
			"user%06d:group-00000000:%s\n",
			i,
			passwordFileHash,
		)
	}

	original := builder.String()

	if len(original) != 78*90 {
		t.Fatal("unexpected regression fixture size")
	}

	mutated := strings.Replace(
		original,
		passwordFileHash,
		"!"+passwordFileHash,
		1,
	)

	// Model corruption with and without a partial final record.
	for _, size := range []int{4096, 45*90 + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			path := newPasswordFile(t, original)

			err := passwordfile.Apply(
				path,
				passwordfile.Change{
					Username:  "user000000",
					Operation: passwordfile.Lock,
				},
				func(candidate string) error {
					return os.WriteFile(
						candidate,
						[]byte(mutated[:size]),
						0600,
					)
				},
			)

			if err == nil {
				t.Fatal("truncated candidate was accepted")
			}

			assertPasswordFile(t, path, original)
		})
	}
}

func TestPasswordFilePreservesOriginalOnMutationFailure(t *testing.T) {
	original := "alice:group-a:" + passwordFileHash + "\n"
	path := newPasswordFile(t, original)

	expected := errors.New("simulated command failure")

	err := passwordfile.Apply(
		path,
		passwordfile.Change{
			Username:  "alice",
			Operation: passwordfile.Lock,
		},
		func(candidate string) error {
			if err := os.WriteFile(
				candidate,
				[]byte("partial"),
				0600,
			); err != nil {
				return err
			}

			return expected
		},
	)

	if !errors.Is(err, expected) {
		t.Fatalf("expected mutation error, got %v", err)
	}

	assertPasswordFile(t, path, original)
}

func TestPasswordFileRejectsMalformedOriginal(t *testing.T) {
	original := "alice:group-a:" + passwordFileHash + "\nbroken"
	path := newPasswordFile(t, original)

	err := passwordfile.Apply(
		path,
		passwordfile.Change{
			Username:  "alice",
			Operation: passwordfile.Lock,
		},
		func(string) error {
			t.Fatal("mutation ran against an invalid baseline")
			return nil
		},
	)

	if err == nil {
		t.Fatal("malformed original was accepted")
	}

	assertPasswordFile(t, path, original)
}

func TestPasswordFileRejectsMissingOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ocpasswd")

	err := passwordfile.Apply(
		path,
		passwordfile.Change{
			Username:  "alice",
			Operation: passwordfile.Upsert,
			Group:     "*",
		},
		func(string) error {
			t.Fatal("mutation ran without an existing password file")
			return nil
		},
	)

	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing file error, got %v", err)
	}

	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf(
			"missing password file was unexpectedly created: %v",
			err,
		)
	}
}

func TestPasswordFileSerializesConcurrentCreates(t *testing.T) {
	original := "existing:*:" + passwordFileHash + "\n"
	path := newPasswordFile(t, original)

	const count = 20

	var wg sync.WaitGroup

	results := make(chan error, count)

	for i := 0; i < count; i++ {
		username := fmt.Sprintf("user%02d", i)

		wg.Add(1)

		go func() {
			defer wg.Done()

			results <- passwordfile.Apply(
				path,
				passwordfile.Change{
					Username:  username,
					Operation: passwordfile.Upsert,
					Group:     "*",
				},
				func(candidate string) error {
					data, err := os.ReadFile(candidate)
					if err != nil {
						return err
					}

					line := username + ":*:" + passwordFileHash + "\n"

					return os.WriteFile(
						candidate,
						append(data, line...),
						0600,
					)
				},
			)
		}()
	}

	wg.Wait()
	close(results)

	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.HasPrefix(string(data), original) ||
		strings.Count(string(data), "\n") != count+1 {
		t.Fatal(
			"concurrent mutation lost or added unexpected records",
		)
	}

	for i := 0; i < count; i++ {
		line := fmt.Sprintf(
			"user%02d:*:%s\n",
			i,
			passwordFileHash,
		)

		if strings.Count(string(data), line) != 1 {
			t.Fatal("concurrent account was lost or duplicated")
		}
	}

	assertPasswordFile(t, path, string(data))
}

func TestPasswordFileRejectsUnsafeUpsert(t *testing.T) {
	h := passwordFileHash

	original := "alice:group-a:!" + h + "\n"

	for name, candidate := range map[string]string{
		"unlocked account": "alice:group-a:" + h + "\n",
		"wrong group":      "alice:group-b:!" + h + "\n",
		"invalid new hash": "alice:group-a:!not-a-valid-generated-hash\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := newPasswordFile(t, original)

			err := passwordfile.Apply(
				path,
				passwordfile.Change{
					Username:  "alice",
					Operation: passwordfile.Upsert,
					Group:     "group-a",
				},
				func(candidatePath string) error {
					return os.WriteFile(
						candidatePath,
						[]byte(candidate),
						0600,
					)
				},
			)

			if err == nil {
				t.Fatal("unsafe update was accepted")
			}

			assertPasswordFile(t, path, original)
		})
	}
}

func TestPasswordFileRejectsExternalReplacement(t *testing.T) {
	h := passwordFileHash

	original := "alice:*:" + h + "\n"
	external := original + "external:*:" + h + "\n"

	path := newPasswordFile(t, original)

	err := passwordfile.Apply(
		path,
		passwordfile.Change{
			Username:  "alice",
			Operation: passwordfile.Lock,
		},
		func(candidate string) error {
			if err := os.WriteFile(
				candidate,
				[]byte("alice:*:!"+h+"\n"),
				0600,
			); err != nil {
				return err
			}

			return os.WriteFile(path, []byte(external), 0640)
		},
	)

	if err == nil {
		t.Fatal("concurrent external modification was not detected")
	}

	assertPasswordFile(t, path, external)
}
