package units

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/worker/userexpiry"
	"github.com/stretchr/testify/require"
)

// A single account whose eligibility changes only after
// successful persistence.
type expiryEnforcementFixture struct {
	userexpiry.Repository
	actions     []string
	failures    map[string]error
	deactivated bool
}

func (f *expiryEnforcementFixture) record(action string) error {
	f.actions = append(f.actions, action)
	return f.failures[action]
}

func (f *expiryEnforcementFixture) ExpiredUsers(
	context.Context,
	time.Time,
) ([]models.OcservUser, error) {
	if f.deactivated {
		return nil, nil
	}

	return []models.OcservUser{
		{ID: 1, Username: "alice"},
	}, nil
}

func (f *expiryEnforcementFixture) MonthlyUsers(
	context.Context,
	time.Time,
) ([]models.OcservUser, error) {
	if !f.deactivated {
		return nil, nil
	}

	return []models.OcservUser{
		{ID: 1, Username: "alice"},
	}, nil
}

func (f *expiryEnforcementFixture) Deactivate(
	ctx context.Context,
	_ uint,
	_ time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := f.record("deactivate"); err != nil {
		return err
	}

	f.deactivated = true
	return nil
}

func (f *expiryEnforcementFixture) Reactivate(
	ctx context.Context,
	_ uint,
	_ time.Time,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := f.record("reactivate"); err != nil {
		return err
	}

	f.deactivated = false
	return nil
}

func (f *expiryEnforcementFixture) Lock(string) error {
	return f.record("lock")
}

func (f *expiryEnforcementFixture) Disconnect(string) error {
	return f.record("disconnect")
}

func (f *expiryEnforcementFixture) Unlock(string) error {
	return f.record("unlock")
}

func TestWorkerUserExpiryEnforcesBeforeDeactivation(t *testing.T) {
	f := &expiryEnforcementFixture{}

	require.NoError(
		t,
		userexpiry.New(f, f).Expire(context.Background(), time.Now()),
	)

	require.Equal(
		t,
		[]string{"lock", "disconnect", "deactivate"},
		f.actions,
	)

	require.True(t, f.deactivated)
}

func TestWorkerUserExpiryRetriesFailedEnforcement(t *testing.T) {
	lockErr := errors.New("lock failed")
	disconnectErr := errors.New("disconnect failed")
	dbErr := errors.New("database failed")

	for _, tc := range []struct {
		name     string
		failures map[string]error
		actions  []string
	}{
		{
			"lock failure",
			map[string]error{"lock": lockErr},
			[]string{"lock", "disconnect"},
		},
		{
			"disconnect failure",
			map[string]error{"disconnect": disconnectErr},
			[]string{"lock", "disconnect"},
		},
		{
			"both failures",
			map[string]error{
				"lock":       lockErr,
				"disconnect": disconnectErr,
			},
			[]string{"lock", "disconnect"},
		},
		{
			"persistence failure",
			map[string]error{"deactivate": dbErr},
			[]string{"lock", "disconnect", "deactivate"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &expiryEnforcementFixture{
				failures: tc.failures,
			}

			u := userexpiry.New(f, f)
			ctx := context.Background()
			now := time.Now()

			err := u.Expire(ctx, now)

			for _, expected := range tc.failures {
				require.ErrorIs(t, err, expected)
			}

			require.Equal(t, tc.actions, f.actions)
			require.False(t, f.deactivated)

			f.failures = nil
			f.actions = nil

			require.NoError(t, u.Expire(ctx, now))

			require.Equal(
				t,
				[]string{"lock", "disconnect", "deactivate"},
				f.actions,
			)

			require.True(t, f.deactivated)

			f.actions = nil

			require.NoError(t, u.Expire(ctx, now))
			require.Empty(t, f.actions)
		})
	}
}

func TestWorkerMonthlyReactivationUnlocksBeforePersistence(t *testing.T) {
	f := &expiryEnforcementFixture{
		deactivated: true,
	}

	require.NoError(
		t,
		userexpiry.New(f, f).ActivateMonthly(
			context.Background(),
			time.Now(),
		),
	)

	require.Equal(
		t,
		[]string{"unlock", "reactivate"},
		f.actions,
	)

	require.False(t, f.deactivated)
}

func TestWorkerMonthlyReactivationRetriesFailure(t *testing.T) {
	for _, tc := range []struct {
		action string
		calls  []string
	}{
		{"unlock", []string{"unlock"}},
		{"reactivate", []string{"unlock", "reactivate"}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			failure := errors.New(tc.action + " failed")

			f := &expiryEnforcementFixture{
				deactivated: true,
				failures: map[string]error{
					tc.action: failure,
				},
			}

			u := userexpiry.New(f, f)
			ctx := context.Background()
			now := time.Now()

			require.ErrorIs(
				t,
				u.ActivateMonthly(ctx, now),
				failure,
			)

			require.Equal(t, tc.calls, f.actions)
			require.True(t, f.deactivated)

			f.failures = nil
			f.actions = nil

			require.NoError(t, u.ActivateMonthly(ctx, now))

			require.Equal(
				t,
				[]string{"unlock", "reactivate"},
				f.actions,
			)

			require.False(t, f.deactivated)
		})
	}
}

type failingExpiryAccess struct {
	expiryAccess
	failure error
}

func (a *failingExpiryAccess) Lock(username string) error {
	if err := a.expiryAccess.Lock(username); err != nil {
		return err
	}

	if username == "failed" {
		return a.failure
	}

	return nil
}

func TestWorkerUserExpiryProcessesConcurrentAccountsDespiteFailure(
	t *testing.T,
) {
	now := time.Now()
	expiredAt := now.Add(-time.Hour)

	repo := &expiryRepository{
		expired: []models.OcservUser{
			{ID: 1, Username: "failed", ExpireAt: &expiredAt},
			{ID: 2, Username: "alice", ExpireAt: &expiredAt},
			{ID: 3, Username: "bob", ExpireAt: &expiredAt},
			{ID: 4, Username: "carol", ExpireAt: &expiredAt},
		},
	}

	failure := errors.New("lock failed")

	access := &failingExpiryAccess{
		failure: failure,
	}

	err := userexpiry.New(repo, access).Expire(
		context.Background(),
		now,
	)

	require.ErrorIs(t, err, failure)

	require.ElementsMatch(
		t,
		[]uint{2, 3, 4},
		repo.deactivated,
	)

	require.ElementsMatch(
		t,
		[]string{"failed", "alice", "bob", "carol"},
		access.locked,
	)

	require.ElementsMatch(
		t,
		[]string{"failed", "alice", "bob", "carol"},
		access.disconnected,
	)
}
