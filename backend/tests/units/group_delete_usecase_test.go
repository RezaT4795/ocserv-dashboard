package units

import (
	"context"
	"errors"
	"testing"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	groupusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/groups"
	"github.com/stretchr/testify/require"
)

type groupDeleteRepository struct {
	groupusecase.Repository

	calls   *[]string
	getErr  error
	err     error
	deleted bool
}

func (r *groupDeleteRepository) GetByID(
	_ context.Context,
	id string,
) (*models.OcservGroup, error) {
	*r.calls = append(*r.calls, "get:"+id)

	if r.getErr != nil {
		return nil, r.getErr
	}

	return &models.OcservGroup{
		ID:   7,
		Name: "premium",
	}, nil
}

func (r *groupDeleteRepository) DeleteAndResetUsers(
	_ context.Context,
	id, name string,
) error {
	*r.calls = append(*r.calls, "commit:"+id+":"+name)

	if r.err != nil {
		return r.err
	}

	r.deleted = true

	return nil
}

type groupDeleteConfigStore struct {
	groupusecase.ConfigStore

	calls *[]string
	err   error
}

func (s *groupDeleteConfigStore) Delete(name string) error {
	*s.calls = append(*s.calls, "cleanup:"+name)
	return s.err
}

type groupDeleteReloader struct {
	calls *[]string
	err   error
}

func (r *groupDeleteReloader) Reload() (string, error) {
	*r.calls = append(*r.calls, "reload")
	return "", r.err
}

func TestGroupDeleteUsecaseRetainsDatabaseRecordOnFailure(t *testing.T) {
	failure := errors.New("injected failure")

	tests := []struct {
		name                                     string
		getErr, cleanupErr, reloadErr, commitErr error
		expected                                 []string
	}{
		{
			name:     "load failure",
			getErr:   failure,
			expected: []string{"get:7"},
		},
		{
			name:       "cleanup failure",
			cleanupErr: failure,
			expected: []string{
				"get:7",
				"cleanup:premium",
			},
		},
		{
			name:      "reload failure",
			reloadErr: failure,
			expected: []string{
				"get:7",
				"cleanup:premium",
				"reload",
			},
		},
		{
			name:      "database failure",
			commitErr: failure,
			expected: []string{
				"get:7",
				"cleanup:premium",
				"reload",
				"commit:7:premium",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string

			repo := &groupDeleteRepository{
				calls:  &calls,
				getErr: tc.getErr,
				err:    tc.commitErr,
			}

			config := &groupDeleteConfigStore{
				calls: &calls,
				err:   tc.cleanupErr,
			}

			reloader := &groupDeleteReloader{
				calls: &calls,
				err:   tc.reloadErr,
			}

			usecase := groupusecase.New(repo, config, reloader)

			require.ErrorIs(t,
				usecase.Delete(context.Background(), "7"),
				failure,
			)

			require.Equal(t, tc.expected, calls)
			require.False(t, repo.deleted)

			// Retry after the underlying failure has been resolved.
			calls = nil

			repo.getErr = nil
			repo.err = nil
			config.err = nil
			reloader.err = nil

			require.NoError(t,
				usecase.Delete(context.Background(), "7"),
			)

			require.Equal(t, []string{
				"get:7",
				"cleanup:premium",
				"reload",
				"commit:7:premium",
			}, calls)

			require.True(t, repo.deleted)
		})
	}
}
