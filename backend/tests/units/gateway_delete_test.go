package units

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v5"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/repository"
	gatewaycontroller "github.com/mmtaee/ocserv-dashboard/backend/internal/services/admin_api/gateway"
	gatewayusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/gateway"
	ocservuser "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/users"
	"github.com/mmtaee/ocserv-dashboard/backend/pkg/middlewares"
	"github.com/stretchr/testify/require"
)

type deletionRepo struct {
	subscriptionRepo
	trace       *[]string
	failDelete  bool
	lockedOwner uint
}

func (r *deletionRepo) WithTransaction(
	ctx context.Context,
	run func(repository.OcservUserBulkTx) error,
) error {
	r.transactions++

	account := r.account

	if r.lockedOwner != 0 {
		account.OwnerID = r.lockedOwner
	}

	tx := &deletionTx{
		bulkUserTx: bulkUserTx{
			users: map[uint]models.OcservUser{
				account.ID: account,
			},
		},
		trace:      r.trace,
		failDelete: r.failDelete,
	}

	if err := run(tx); err != nil {
		return err
	}

	*r.trace = append(*r.trace, "commit")

	if r.failCommit {
		return errors.New("private commit failure")
	}

	r.account = tx.users[account.ID]

	return nil
}

type deletionTx struct {
	bulkUserTx
	trace      *[]string
	failDelete bool
}

func (tx *deletionTx) Delete(
	ctx context.Context,
	id uint,
) (*models.OcservUser, error) {
	*tx.trace = append(*tx.trace, "database-delete")

	if tx.failDelete {
		return nil, errors.New(
			"private database delete failure",
		)
	}

	return tx.bulkUserTx.Delete(ctx, id)
}

type deletionAccounts struct {
	ocservuser.AccountStore
	trace   *[]string
	present bool
	fail    bool
}

func (a *deletionAccounts) Delete(
	username string,
) (string, error) {
	*a.trace = append(
		*a.trace,
		"credentials-delete:"+username,
	)

	// Simulate a partial deletion even when the
	// operation returns an error.
	a.present = false

	if a.fail {
		return "", errors.New(
			"private credential delete failure",
		)
	}

	return "", nil
}

type deletionRuntime struct {
	ocservuser.OCCTL
	trace                     *[]string
	failReload, failTerminate bool
}

func (r *deletionRuntime) Reload() (string, error) {
	*r.trace = append(*r.trace, "reload")

	if r.failReload {
		return "", errors.New("private reload failure")
	}

	return "", nil
}

func (r *deletionRuntime) Terminate(
	username string,
) (string, error) {
	*r.trace = append(
		*r.trace,
		"terminate:"+username,
	)

	if r.failTerminate {
		return "", errors.New(
			"private terminate failure",
		)
	}

	return "", nil
}

func deletionFixture() (
	*deletionRepo,
	*deletionAccounts,
	*deletionRuntime,
	*echo.Echo,
) {
	f := newGatewayStatusFixture()

	trace := []string{}

	repo := &deletionRepo{
		subscriptionRepo: subscriptionRepo{
			account: *f.account,
		},
		trace: &trace,
	}

	accounts := &deletionAccounts{
		trace:   &trace,
		present: true,
	}

	runtime := &deletionRuntime{
		trace: &trace,
	}

	users := ocservuser.New(
		repo,
		accounts,
		runtime,
		nil,
	)

	uc := gatewayusecase.New(
		f.provisioning,
		f.provisioning,
		users,
		repo,
		"", nil, "",
	)

	controller := gatewaycontroller.New(uc)

	e := echo.New()

	e.Group(
		"/api/gateway",
		middlewares.GatewayTokenMiddleware("test-token"),
	).DELETE(
		"/users/:username",
		controller.DeleteUser,
	)

	return repo, accounts, runtime, e
}

func deletionRequest(
	e *echo.Echo,
	username, token string,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(
		http.MethodDelete,
		"/api/gateway/users/"+username,
		nil,
	)

	req.Header.Set(
		echo.HeaderAuthorization,
		"Bearer "+token,
	)

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	return rec
}

func TestGatewayDeleteUserContract(t *testing.T) {
	r, a, _, e := deletionFixture()

	rec := deletionRequest(
		e,
		"alice",
		"test-token",
	)

	require.Equal(
		t,
		http.StatusOK,
		rec.Code,
		rec.Body.String(),
	)

	require.JSONEq(
		t,
		`{
			"remote_user_id":"42",
			"username":"alice",
			"deleted":true
		}`,
		rec.Body.String(),
	)

	require.Zero(t, r.account.ID)
	require.False(t, a.present)

	require.Equal(
		t,
		[]string{
			"database-delete",
			"credentials-delete:alice",
			"reload",
			"terminate:alice",
			"commit",
		},
		*r.trace,
	)

	// Preserve the original API contract when attempting
	// to delete an account that no longer exists.
	rec = deletionRequest(
		e,
		"alice",
		"test-token",
	)

	require.Equal(
		t,
		http.StatusNotFound,
		rec.Code,
		rec.Body.String(),
	)

	require.Equal(t, 1, r.transactions)
}

func TestGatewayDeleteUserRejectsInvalidOrUnownedRequests(
	t *testing.T,
) {
	for _, tc := range []struct {
		name, username, token string
		owner, lockedOwner    uint
		status, transactions  int
	}{
		{
			"invalid username",
			"a!",
			"test-token",
			7, 0, 400, 0,
		},
		{
			"missing user",
			"missing",
			"test-token",
			7, 0, 404, 0,
		},
		{
			"wrong owner",
			"alice",
			"test-token",
			8, 0, 404, 0,
		},
		{
			"owner changed",
			"alice",
			"test-token",
			7, 8, 404, 1,
		},
		{
			"unauthorized",
			"alice",
			"wrong-token",
			7, 0, 401, 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, a, _, e := deletionFixture()

			r.account.OwnerID = tc.owner
			r.lockedOwner = tc.lockedOwner

			before := r.account

			rec := deletionRequest(
				e,
				tc.username,
				tc.token,
			)

			require.Equal(
				t,
				tc.status,
				rec.Code,
				rec.Body.String(),
			)

			require.Equal(
				t,
				tc.transactions,
				r.transactions,
			)

			require.Equal(t, before, r.account)
			require.True(t, a.present)
			require.Empty(t, *r.trace)
		})
	}
}

func TestGatewayDeleteUserRetriesAfterFailures(
	t *testing.T,
) {
	for _, failure := range []string{
		"database-delete",
		"credentials",
		"reload",
		"terminate",
		"commit",
	} {
		t.Run(failure, func(t *testing.T) {
			r, a, runtime, e := deletionFixture()

			before := r.account

			r.failDelete = failure == "database-delete"
			a.fail = failure == "credentials"

			runtime.failReload =
				failure == "reload"

			runtime.failTerminate =
				failure == "terminate"

			r.failCommit = failure == "commit"

			rec := deletionRequest(
				e,
				"alice",
				"test-token",
			)

			require.Equal(
				t,
				http.StatusInternalServerError,
				rec.Code,
				rec.Body.String(),
			)

			require.NotContains(
				t,
				rec.Body.String(),
				"private",
			)

			require.Equal(t, before, r.account)

			switch failure {
			case "database-delete":
				require.True(t, a.present)

				require.Equal(
					t,
					[]string{"database-delete"},
					*r.trace,
				)

			case "credentials":
				require.False(t, a.present)

				require.Equal(
					t,
					[]string{
						"database-delete",
						"credentials-delete:alice",
					},
					*r.trace,
				)

			case "reload", "terminate":
				require.False(t, a.present)

				require.Equal(
					t,
					[]string{
						"database-delete",
						"credentials-delete:alice",
						"reload",
						"terminate:alice",
					},
					*r.trace,
				)

			case "commit":
				require.False(t, a.present)
				require.Contains(t, *r.trace, "commit")
			}

			// Remove the injected failure and retry.
			r.failDelete = false
			a.fail = false
			runtime.failReload = false
			runtime.failTerminate = false
			r.failCommit = false

			*r.trace = nil

			rec = deletionRequest(
				e,
				"alice",
				"test-token",
			)

			require.Equal(
				t,
				http.StatusOK,
				rec.Code,
				rec.Body.String(),
			)

			require.Zero(t, r.account.ID)
			require.False(t, a.present)

			require.Equal(
				t,
				[]string{
					"database-delete",
					"credentials-delete:alice",
					"reload",
					"terminate:alice",
					"commit",
				},
				*r.trace,
			)
		})
	}
}
