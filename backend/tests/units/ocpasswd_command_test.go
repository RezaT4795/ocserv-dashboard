package units

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/passwordfile"
)

const commandHash = "$5$abcdefghijklmnop$" +
	"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func fakeOcpasswd(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "ocpasswd")
	logPath := filepath.Join(dir, "commands")
	t.Setenv("OCSERV_TEST_COMMAND_LOG", logPath)
	t.Setenv("OCSERV_TEST_FAIL_OPERATION", "")
	t.Setenv("OCSERV_TEST_TRUNCATE_OPERATION", "")

	script := `#!/bin/sh
op="$1"; shift
group=""
if [ "$op" = "-g" ]; then group="$1"; shift; fi
[ "$#" -eq 4 ] && [ "$1" = "-c" ] && [ "$3" = "--" ] || exit 90
candidate="$2"
username="$4"
case "$candidate" in
  */.ocpasswd-txn-*/ocpasswd) ;;
  *) exit 91 ;;
esac
printf '%s\n' "$op" >> "$OCSERV_TEST_COMMAND_LOG" || exit 92
if [ "$op" = "-g" ]; then
  IFS= read -r password || exit 93
  IFS= read -r confirmation || exit 94
  [ "$password" = "$confirmation" ] && [ "$password" = "test-password" ] || exit 95
fi
if [ "$op" = "$OCSERV_TEST_FAIL_OPERATION" ]; then
  printf 'partial' > "$candidate"
  printf 'simulated failure\n' >&2
  exit 96
fi
if [ "$op" = "$OCSERV_TEST_TRUNCATE_OPERATION" ]; then
  printf 'partial' > "$candidate"
  exit 0
fi
awk -F: -v OFS=: -v op="$op" -v user="$username" -v group="$group" -v hash='` + commandHash + `' '
$1 == user {
  found=1
  if (op == "-d") next
  if (op == "-g") { $2=group; $3=hash }
  if (op == "-l" && $3 !~ /^!/) $3="!" $3
  if (op == "-u") sub(/^!/, "", $3)
}
{ print }
END { if (!found && op == "-g") print user,group,hash }
' "$candidate" > "$candidate.new" && mv "$candidate.new" "$candidate"
`
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return path, logPath
}

func assertOcpasswdCommands(t *testing.T, path, expected string) {
	t.Helper()
	log, err := os.ReadFile(path)
	if err != nil || string(log) != expected {
		t.Fatalf("unexpected command sequence: %q, error: %v", log, err)
	}
}

func TestOcpasswdCommandLifecycle(t *testing.T) {
	executable, logPath := fakeOcpasswd(t)
	bob := "bob:*:" + passwordFileHash + "\n"
	path := newPasswordFile(t, bob)
	run := func(operation passwordfile.Operation, group, expected string) {
		t.Helper()
		password := ""
		if operation == passwordfile.Upsert {
			password = "test-password"
		}
		if _, err := passwordfile.RunOcpasswd(path, executable, passwordfile.Change{
			Username: "alice", Operation: operation, Group: group,
		}, password); err != nil {
			t.Fatal(err)
		}
		assertPasswordFile(t, path, expected)
	}

	run(passwordfile.Upsert, "*", bob+"alice:*:"+commandHash+"\n")
	run(passwordfile.Lock, "", bob+"alice:*:!"+commandHash+"\n")
	run(passwordfile.Lock, "", bob+"alice:*:!"+commandHash+"\n")
	run(passwordfile.Upsert, "new-group", bob+"alice:new-group:!"+commandHash+"\n")
	run(passwordfile.Unlock, "", bob+"alice:new-group:"+commandHash+"\n")
	run(passwordfile.Unlock, "", bob+"alice:new-group:"+commandHash+"\n")
	run(passwordfile.Delete, "", bob)
	run(passwordfile.Delete, "", bob)
	assertOcpasswdCommands(t, logPath, "-g\n-l\n-g\n-l\n-u\n-d\n")
}

func TestOcpasswdCommandPreservesOriginalOnFailedRelock(t *testing.T) {
	executable, logPath := fakeOcpasswd(t)
	t.Setenv("OCSERV_TEST_FAIL_OPERATION", "-l")
	before := "alice:old-group:!" + passwordFileHash + "\nbob:*:" + passwordFileHash + "\n"
	path := newPasswordFile(t, before)

	output, err := passwordfile.RunOcpasswd(path, executable, passwordfile.Change{
		Username: "alice", Operation: passwordfile.Upsert, Group: "new-group",
	}, "test-password")
	if err == nil || !strings.Contains(output, "simulated failure") {
		t.Fatal("expected staged relock failure")
	}
	assertPasswordFile(t, path, before)
	assertOcpasswdCommands(t, logPath, "-g\n-l\n")
}

func TestOcpasswdCommandRejectsSuccessfulTruncation(t *testing.T) {
	executable, logPath := fakeOcpasswd(t)
	t.Setenv("OCSERV_TEST_TRUNCATE_OPERATION", "-g")
	before := "bob:*:" + passwordFileHash + "\n"
	path := newPasswordFile(t, before)
	_, err := passwordfile.RunOcpasswd(path, executable, passwordfile.Change{
		Username: "alice", Operation: passwordfile.Upsert, Group: "*",
	}, "test-password")
	if err == nil {
		t.Fatal("accepted truncated candidate")
	}
	assertPasswordFile(t, path, before)
	assertOcpasswdCommands(t, logPath, "-g\n")
}

func TestOcpasswdCommandRejectsInvalidPassword(t *testing.T) {
	executable, logPath := fakeOcpasswd(t)
	before := "bob:*:" + passwordFileHash + "\n"
	path := newPasswordFile(t, before)
	for _, password := range []string{"", "a\nb", "a\rb", "a\x00b"} {
		if _, err := passwordfile.RunOcpasswd(path, executable, passwordfile.Change{
			Username: "alice", Operation: passwordfile.Upsert, Group: "*",
		}, password); err == nil {
			t.Fatal("accepted invalid password")
		}
		assertPasswordFile(t, path, before)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatal("invalid input reached ocpasswd")
	}
}

func TestOcpasswdCommandRealBinary(t *testing.T) {
	executable, err := exec.LookPath("ocpasswd")
	if err != nil {
		t.Skip("ocpasswd not installed")
	}
	bob := "bob:*:" + passwordFileHash + "\n"
	path := newPasswordFile(t, bob)
	run := func(operation passwordfile.Operation, group, password string) string {
		t.Helper()
		if _, err := passwordfile.RunOcpasswd(path, executable, passwordfile.Change{
			Username: "alice", Operation: operation, Group: group,
		}, password); err != nil {
			t.Fatalf("%s: %v", operation, err)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(content), bob) {
			t.Fatal("unrelated account changed")
		}
		return string(content)
	}
	created := run(passwordfile.Upsert, "*", "test-password-1")
	if !strings.Contains(created, "alice:*:") {
		t.Fatal("default group missing")
	}
	locked := run(passwordfile.Lock, "", "")
	if !strings.Contains(locked, "alice:*:!") {
		t.Fatal("account was not locked")
	}
	updated := run(passwordfile.Upsert, "new-group", "test-password-2")
	if !strings.Contains(updated, "alice:new-group:!") {
		t.Fatal("password update unlocked account")
	}
	oldHash := strings.SplitN(strings.SplitN(locked, "alice:*:!", 2)[1], "\n", 2)[0]
	newHash := strings.SplitN(strings.SplitN(updated, "alice:new-group:!", 2)[1], "\n", 2)[0]
	if oldHash == newHash {
		t.Fatal("password hash was not updated")
	}
	unlocked := run(passwordfile.Unlock, "", "")
	if !strings.Contains(unlocked, "alice:new-group:"+newHash+"\n") {
		t.Fatal("unexpected unlocked account")
	}
	run(passwordfile.Delete, "", "")
	assertPasswordFile(t, path, bob)
}
