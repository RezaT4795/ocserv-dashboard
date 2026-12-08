package units

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/group"
	"github.com/stretchr/testify/require"
)

func TestGroupDeleteFilesPreservesCredentialsAndOverrides(t *testing.T) {
	h := passwordFileHash

	path := newPasswordFile(t,
		"alice:premium:"+h+"\n"+
			"bob:premium:!"+h+"\n"+
			"carol:standard:"+h+"\n"+
			"custom:premium:"+h+"\n",
	)

	groupDir := filepath.Join(filepath.Dir(path), "groups")
	userDir := filepath.Join(filepath.Dir(path), "users")

	require.NoError(t, os.Mkdir(groupDir, 0750))
	require.NoError(t, os.Mkdir(userDir, 0750))

	premium := filepath.Join(groupDir, "premium")
	standard := filepath.Join(groupDir, "standard")

	require.NoError(t, os.WriteFile(
		premium, []byte("max-same-clients = 4\n"), 0640,
	))

	require.NoError(t, os.WriteFile(
		standard, []byte("max-same-clients = 2\n"), 0640,
	))

	alice := filepath.Join(userDir, "alice")
	bob := filepath.Join(userDir, "bob")
	carol := filepath.Join(userDir, "carol")
	custom := filepath.Join(userDir, "custom")

	require.NoError(t, os.Symlink(premium, alice))
	require.NoError(t, os.Symlink("../groups/premium", bob))
	require.NoError(t, os.Symlink(standard, carol))

	require.NoError(t, os.WriteFile(
		custom, []byte("max-same-clients = 9\n"), 0640,
	))

	// A repeated deletion must be safe even when the group file is gone.
	for i := 0; i < 2; i++ {
		require.NoError(t,
			group.DeleteGroupFiles(path, groupDir, userDir, "premium"),
		)

		assertPasswordFile(t, path,
			"alice:*:"+h+"\n"+
				"bob:*:!"+h+"\n"+
				"carol:standard:"+h+"\n"+
				"custom:*:"+h+"\n",
		)

		for _, removed := range []string{premium, alice, bob} {
			_, err := os.Lstat(removed)
			require.ErrorIs(t, err, os.ErrNotExist)
		}

		target, err := os.Readlink(carol)
		require.NoError(t, err)
		require.Equal(t, standard, target)

		content, err := os.ReadFile(custom)
		require.NoError(t, err)
		require.Equal(t, "max-same-clients = 9\n", string(content))

		content, err = os.ReadFile(standard)
		require.NoError(t, err)
		require.Equal(t, "max-same-clients = 2\n", string(content))
	}
}

func TestGroupDeleteFilesRejectsInvalidPasswordFileBeforeCleanup(t *testing.T) {
	before := "alice:premium:truncated"

	path := newPasswordFile(t, before)
	groupDir := filepath.Join(filepath.Dir(path), "groups")
	userDir := filepath.Join(filepath.Dir(path), "users")

	require.NoError(t, os.Mkdir(groupDir, 0750))
	require.NoError(t, os.Mkdir(userDir, 0750))

	premium := filepath.Join(groupDir, "premium")
	require.NoError(t, os.WriteFile(premium, []byte("group config"), 0640))

	link := filepath.Join(userDir, "alice")
	require.NoError(t, os.Symlink(premium, link))

	require.Error(t,
		group.DeleteGroupFiles(path, groupDir, userDir, "premium"),
	)

	assertPasswordFile(t, path, before)
	require.FileExists(t, premium)

	target, err := os.Readlink(link)
	require.NoError(t, err)
	require.Equal(t, premium, target)
}

func TestGroupDeleteFilesRetriesPartialCleanup(t *testing.T) {
	h := passwordFileHash
	path := newPasswordFile(t, "alice:premium:!"+h+"\n")

	groupDir := filepath.Join(filepath.Dir(path), "groups")
	userDir := filepath.Join(filepath.Dir(path), "users")

	require.NoError(t, os.Mkdir(groupDir, 0750))

	premium := filepath.Join(groupDir, "premium")
	require.NoError(t, os.WriteFile(premium, []byte("group config"), 0640))

	// A path which is not a directory makes the inherited-link cleanup fail.
	require.NoError(t, os.WriteFile(userDir, nil, 0600))

	require.Error(t,
		group.DeleteGroupFiles(path, groupDir, userDir, "premium"),
	)

	assertPasswordFile(t, path, "alice:*:!"+h+"\n")
	require.FileExists(t, premium)

	require.NoError(t, os.Remove(userDir))
	require.NoError(t, os.Mkdir(userDir, 0750))

	link := filepath.Join(userDir, "alice")
	require.NoError(t, os.Symlink(premium, link))

	require.NoError(t,
		group.DeleteGroupFiles(path, groupDir, userDir, "premium"),
	)

	assertPasswordFile(t, path, "alice:*:!"+h+"\n")

	_, err := os.Lstat(link)
	require.ErrorIs(t, err, os.ErrNotExist)

	_, err = os.Lstat(premium)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestGroupDeleteFilesRejectsUnsafeNamesAndGroupPath(t *testing.T) {
	before := "alice:premium:" + passwordFileHash + "\n"

	path := newPasswordFile(t, before)
	groupDir := filepath.Join(filepath.Dir(path), "groups")
	userDir := filepath.Join(filepath.Dir(path), "users")

	require.NoError(t, os.Mkdir(groupDir, 0750))

	names := []string{
		"",
		".",
		"..",
		"../premium",
		"/premium",
		"/",
		"*",
		"defaults",
	}

	for _, name := range names {
		require.Error(t,
			group.DeleteGroupFiles(path, groupDir, userDir, name),
		)
	}

	require.NoError(t,
		os.Mkdir(filepath.Join(groupDir, "premium"), 0750),
	)

	require.Error(t,
		group.DeleteGroupFiles(path, groupDir, userDir, "premium"),
	)

	assertPasswordFile(t, path, before)
	require.DirExists(t, filepath.Join(groupDir, "premium"))
}
