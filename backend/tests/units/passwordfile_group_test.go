package units

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/passwordfile"
)

func TestPasswordFileResetGroupPreservesCredentials(t *testing.T) {
	h := passwordFileHash

	before := "# group-a account assignments\n\n" +
		"alice:group-a:" + h + "\n" +
		"bob:group-a:!" + h + "\n" +
		"imported:group-a:opaque-existing-hash\n" +
		"carol:group-ab:" + h + "\n" +
		"dave:*:!" + h + "\n" +
		"erin::" + h + "\n"

	expected := "# group-a account assignments\n\n" +
		"alice:*:" + h + "\n" +
		"bob:*:!" + h + "\n" +
		"imported:*:opaque-existing-hash\n" +
		"carol:group-ab:" + h + "\n" +
		"dave:*:!" + h + "\n" +
		"erin::" + h + "\n"

	path := newPasswordFile(t, before)

	if err := passwordfile.ResetGroup(path, "group-a"); err != nil {
		t.Fatal(err)
	}

	assertPasswordFile(t, path, expected)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := passwordfile.ResetGroup(path, "group-a"); err != nil {
		t.Fatal(err)
	}

	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if !os.SameFile(info, after) {
		t.Fatal("retry replaced an unchanged password file")
	}

	assertPasswordFile(t, path, expected)
}

func TestPasswordFileResetGroupLargeFile(t *testing.T) {
	var before, expected strings.Builder

	const count = 100

	for i := 0; i < count; i++ {
		group := "group-a"
		destination := "*"

		if i%2 == 0 {
			group = "group-b"
			destination = group
		}

		hash := passwordFileHash

		if i%3 == 0 {
			hash = "!" + hash
		}

		fmt.Fprintf(
			&before,
			"user%03d:%s:%s\n",
			i, group, hash,
		)

		fmt.Fprintf(
			&expected,
			"user%03d:%s:%s\n",
			i, destination, hash,
		)
	}

	if before.Len() <= 4096 {
		t.Fatal("test fixture must exceed the historical truncation boundary")
	}

	path := newPasswordFile(t, before.String())

	if err := passwordfile.ResetGroup(path, "group-a"); err != nil {
		t.Fatal(err)
	}

	assertPasswordFile(t, path, expected.String())
}

func TestPasswordFileResetGroupRejectsInvalidSource(t *testing.T) {
	before := "alice:group-a:" + passwordFileHash + "\n"

	groups := []string{
		"",
		"*",
		"defaults",
		" group-a",
		"group-a ",
		"a:b",
		"a\nb",
		"a\x00b",
	}

	for _, group := range groups {
		t.Run(fmt.Sprintf("%q", group), func(t *testing.T) {
			path := newPasswordFile(t, before)

			if err := passwordfile.ResetGroup(path, group); err == nil {
				t.Fatal("accepted invalid source group")
			}

			assertPasswordFile(t, path, before)
		})
	}
}

func TestPasswordFileResetGroupRejectsMalformedOriginal(t *testing.T) {
	h := passwordFileHash

	for name, before := range map[string]string{
		"incomplete line": "alice:group-a:" + h,
		"duplicate account": "alice:group-a:" + h +
			"\nalice:group-b:" + h + "\n",
		"malformed record": "alice:group-a:" + h +
			"\nbob:group-b\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := newPasswordFile(t, before)

			if err := passwordfile.ResetGroup(path, "group-a"); err == nil {
				t.Fatal("accepted malformed original")
			}

			assertPasswordFile(t, path, before)
		})
	}
}

func TestPasswordFileResetGroupSerializesWithAccountChanges(t *testing.T) {
	h := passwordFileHash
	path := newPasswordFile(t, "alice:group-a:!"+h+"\n")

	const count = 20

	var wg sync.WaitGroup

	results := make(chan error, count+1)
	start := make(chan struct{})

	for i := 0; i < count; i++ {
		username := fmt.Sprintf("new%02d", i)

		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			results <- passwordfile.Apply(
				path,
				passwordfile.Change{
					Username:  username,
					Operation: passwordfile.Upsert,
					Group:     "group-b",
				},
				func(candidate string) error {
					data, err := os.ReadFile(candidate)
					if err != nil {
						return err
					}

					return os.WriteFile(
						candidate,
						append(data, username+":group-b:"+h+"\n"...),
						0600,
					)
				},
			)
		}()
	}

	wg.Add(1)

	go func() {
		defer wg.Done()

		<-start

		results <- passwordfile.ResetGroup(path, "group-a")
	}()

	close(start)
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

	content := string(data)

	if !strings.HasPrefix(content, "alice:*:!"+h+"\n") ||
		strings.Count(content, "\n") != count+1 {
		t.Fatal("unexpected final account set")
	}

	for i := 0; i < count; i++ {
		line := fmt.Sprintf("new%02d:group-b:%s\n", i, h)

		if strings.Count(content, line) != 1 {
			t.Fatal("concurrent account was lost or modified")
		}
	}

	assertPasswordFile(t, path, content)
}
