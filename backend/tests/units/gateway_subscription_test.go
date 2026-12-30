package units

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/repository"
	gatewaycontroller "github.com/mmtaee/ocserv-dashboard/backend/internal/services/admin_api/gateway"
	gatewayusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/gateway"
	ocservuser "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/users"
	"github.com/mmtaee/ocserv-dashboard/backend/pkg/middlewares"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

type subscriptionRepo struct {
	ocservuser.Repository
	account                models.OcservUser
	failUpdate, failCommit bool
	transactions           int
	monthlyReset           *time.Time
}

func (r *subscriptionRepo) WithTransaction(
	ctx context.Context,
	run func(repository.OcservUserBulkTx) error,
) error {
	r.transactions++

	tx := &bulkUserTx{
		users: map[uint]models.OcservUser{
			r.account.ID: r.account,
		},
	}

	if r.failUpdate {
		tx.failUpdateID = r.account.ID
	}

	if err := run(tx); err != nil {
		return err
	}

	if r.failCommit {
		return errors.New("private commit failure")
	}

	r.account = tx.users[r.account.ID]

	return nil
}

func (r *subscriptionRepo) FindUser(
	_ context.Context,
	username string,
) (*models.OcservUser, error) {
	if username != r.account.Username {
		return nil, gorm.ErrRecordNotFound
	}

	account := r.account
	return &account, nil
}

func (r *subscriptionRepo) CurrentMonthTotals(
	_ context.Context,
	_ uint,
	reset *time.Time,
) (int, int, error) {
	r.monthlyReset = reset

	return r.account.RunningRx,
		r.account.RunningTx,
		nil
}

type subscriptionAccounts struct {
	ocservuser.AccountStore
	group                 string
	locked                bool
	failGroup, failUnlock bool
	operations            []string
}

func (a *subscriptionAccounts) Create(
	group, _, _ string,
	_ *models.OcservUserConfig,
) error {
	a.operations = append(a.operations, "group:"+group)
	a.group = group

	if a.failGroup && group == "premium" {
		return errors.New("private group error")
	}

	return nil
}

func (a *subscriptionAccounts) UnLock(
	string,
) (string, error) {
	a.operations = append(a.operations, "unlock")
	a.locked = false

	if a.failUnlock {
		return "", errors.New("private unlock error")
	}

	return "", nil
}

func (a *subscriptionAccounts) Lock(
	string,
) (string, error) {
	a.operations = append(a.operations, "lock")
	a.locked = true

	return "", nil
}

type subscriptionRuntime struct {
	ocservuser.OCCTL
	reloads int
}

func (r *subscriptionRuntime) Reload() (string, error) {
	r.reloads++
	return "", nil
}

func subscriptionFixture() (
	*subscriptionRepo,
	*subscriptionAccounts,
	*subscriptionRuntime,
	*echo.Echo,
) {
	f := newGatewayStatusFixture()

	f.account.Group = "defaults"
	f.account.IsLocked = true

	deactivated := time.Date(
		2026, 12, 20, 0, 0, 0, 0, time.UTC,
	)

	f.account.DeactivatedAt = &deactivated

	repo := &subscriptionRepo{
		account: *f.account,
	}

	accounts := &subscriptionAccounts{
		group:  "defaults",
		locked: true,
	}

	runtime := &subscriptionRuntime{}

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
	).PATCH(
		"/users/:username/subscription",
		controller.UpdateUserSubscription,
	)

	return repo, accounts, runtime, e
}

func subscriptionRequest(
	e *echo.Echo,
	username, token, body string,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(
		http.MethodPatch,
		"/api/gateway/users/"+username+"/subscription",
		strings.NewReader(body),
	)

	req.Header.Set(
		echo.HeaderContentType,
		echo.MIMEApplicationJSON,
	)

	req.Header.Set(
		echo.HeaderAuthorization,
		"Bearer "+token,
	)

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	return rec
}

func TestGatewaySubscriptionTrafficLimit(t *testing.T) {
	for _, tt := range []struct {
		body string
		size int64
	}{
		{
			`{"traffic_limit_bytes":54223962112}`,
			50*gatewayGiB + gatewayGiB/2,
		},
		{
			`{"traffic_limit_gb":50}`,
			50 * gatewayGiB,
		},
	} {
		t.Run(tt.body, func(t *testing.T) {
			r, a, runtime, e := subscriptionFixture()

			before := r.account

			rec := subscriptionRequest(
				e, "alice", "test-token", tt.body,
			)

			require.Equal(
				t, http.StatusOK, rec.Code, rec.Body.String(),
			)

			var result gatewayusecase.UserStatusResponse

			require.NoError(
				t,
				json.Unmarshal(rec.Body.Bytes(), &result),
			)

			require.Equal(
				t, tt.size, result.TrafficLimitBytes,
			)

			require.Equal(
				t,
				float64(tt.size)/float64(gatewayGiB),
				result.TrafficLimitGB,
			)

			before.TrafficSize = tt.size

			require.Equal(t, before, r.account)
			require.Empty(t, a.operations)
			require.Zero(t, runtime.reloads)
		})
	}
}

func TestGatewaySubscriptionActivationPreservesUsageAndExpiry(
	t *testing.T,
) {
	r, a, _, e := subscriptionFixture()
	before := r.account

	rec := subscriptionRequest(
		e, "alice", "test-token", `{"activate":true}`,
	)

	require.Equal(
		t, http.StatusOK, rec.Code, rec.Body.String(),
	)

	before.IsLocked = false
	before.DeactivatedAt = nil

	require.Equal(t, before, r.account)
	require.False(t, a.locked)
	require.Equal(t, []string{"unlock"}, a.operations)
}

func TestGatewaySubscriptionRenewal(t *testing.T) {
	r, a, runtime, e := subscriptionFixture()

	r.account.TrafficType = models.MonthlyRxTx
	beforeReset := r.account.UsageResetAt

	rec := subscriptionRequest(
		e, "alice", "test-token",
		`{
			"traffic_limit_gb":20,
			"expire_at":"2027-03-31",
			"reset_traffic_usage":true,
			"activate":true,
			"group":"premium"
		}`,
	)

	require.Equal(
		t, http.StatusOK, rec.Code, rec.Body.String(),
	)

	require.Equal(
		t, models.ExpiryModeFixed, r.account.ExpiryMode,
	)

	require.Equal(
		t,
		"2027-03-31",
		r.account.ExpireAt.Format("2006-01-02"),
	)

	require.Equal(t, 20*gatewayGiB, r.account.TrafficSize)

	require.Zero(t, r.account.RunningRx)
	require.Zero(t, r.account.RunningTx)

	require.True(
		t, r.account.UsageResetAt.After(*beforeReset),
	)

	require.Equal(
		t, r.account.UsageResetAt, r.monthlyReset,
	)

	require.False(t, r.account.IsLocked)
	require.Nil(t, r.account.DeactivatedAt)

	require.Equal(t, "premium", r.account.Group)
	require.Equal(t, "premium", a.group)

	require.False(t, a.locked)

	require.Equal(
		t,
		[]string{"group:premium", "unlock"},
		a.operations,
	)

	require.Equal(t, 1, runtime.reloads)
}

func TestGatewaySubscriptionExpiryAndGroupDoNotActivate(
	t *testing.T,
) {
	r, a, _, e := subscriptionFixture()

	days := 30

	r.account.ExpiryMode = models.ExpiryModeFirstConnection
	r.account.ExpireDaysAfterFirstConnection = &days
	r.account.FirstConnectedAt = r.account.ExpireAt

	rec := subscriptionRequest(
		e, "alice", "test-token",
		`{"unlimited":true,"group":"premium"}`,
	)

	require.Equal(
		t, http.StatusOK, rec.Code, rec.Body.String(),
	)

	require.Equal(
		t, models.ExpiryModeUnlimited, r.account.ExpiryMode,
	)

	require.Nil(t, r.account.ExpireAt)
	require.Nil(t, r.account.FirstConnectedAt)
	require.Nil(t, r.account.ExpireDaysAfterFirstConnection)

	require.True(t, r.account.IsLocked)
	require.NotNil(t, r.account.DeactivatedAt)
	require.True(t, a.locked)

	require.Equal(
		t,
		[]string{"group:premium"},
		a.operations,
	)
}

func TestGatewaySubscriptionRejectsInvalidOrUnownedRequests(
	t *testing.T,
) {
	for _, tt := range []struct {
		name, username, token, body string
		owner                       uint
		want                        int
	}{
		{
			"empty", "alice", "test-token",
			`{}`, 7, 400,
		},
		{
			"both_limits", "alice", "test-token",
			`{"traffic_limit_gb":1,"traffic_limit_bytes":1}`,
			7, 400,
		},
		{
			"zero_limit", "alice", "test-token",
			`{"traffic_limit_bytes":0}`, 7, 400,
		},
		{
			"negative_limit", "alice", "test-token",
			`{"traffic_limit_gb":-1}`, 7, 400,
		},
		{
			"large_limit", "alice", "test-token",
			`{"traffic_limit_bytes":107374182400001}`,
			7, 400,
		},
		{
			"date", "alice", "test-token",
			`{"expire_at":"31/01/2027"}`, 7, 400,
		},
		{
			"unknown_group", "alice", "test-token",
			`{"group":"missing"}`, 7, 400,
		},
		{
			"unsafe_group", "alice", "test-token",
			`{"group":"../other"}`, 7, 400,
		},
		{
			"wrong_owner", "alice", "test-token",
			`{"activate":true}`, 8, 404,
		},
		{
			"missing", "missing", "test-token",
			`{"activate":true}`, 7, 404,
		},
		{
			"unauthorized", "alice", "wrong",
			`{"activate":true}`, 7, 401,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, a, _, e := subscriptionFixture()

			r.account.OwnerID = tt.owner
			before := r.account

			rec := subscriptionRequest(
				e, tt.username, tt.token, tt.body,
			)

			require.Equal(
				t, tt.want, rec.Code, rec.Body.String(),
			)

			require.Equal(t, before, r.account)
			require.Zero(t, r.transactions)
			require.Empty(t, a.operations)
		})
	}
}

func TestGatewaySubscriptionRejectsQuotaOnFreeAccount(
	t *testing.T,
) {
	r, a, _, e := subscriptionFixture()

	r.account.TrafficType = models.Free
	r.account.TrafficSize = 0

	rec := subscriptionRequest(
		e, "alice", "test-token",
		`{"traffic_limit_gb":1}`,
	)

	require.Equal(
		t, http.StatusBadRequest, rec.Code, rec.Body.String(),
	)

	require.Zero(t, r.account.TrafficSize)
	require.Empty(t, a.operations)
}

func TestGatewaySubscriptionRollsBackOnFailure(
	t *testing.T,
) {
	for _, failure := range []string{
		"persistence",
		"group",
		"unlock",
		"commit",
	} {
		t.Run(failure, func(t *testing.T) {
			r, a, _, e := subscriptionFixture()
			before := r.account

			r.failUpdate = failure == "persistence"
			r.failCommit = failure == "commit"
			a.failGroup = failure == "group"
			a.failUnlock = failure == "unlock"

			const body = `{
				"group":"premium",
				"activate":true,
				"reset_traffic_usage":true
			}`

			rec := subscriptionRequest(
				e, "alice", "test-token", body,
			)

			require.Equal(
				t,
				http.StatusInternalServerError,
				rec.Code,
				rec.Body.String(),
			)

			require.NotContains(t, rec.Body.String(), "private")

			require.Equal(t, before, r.account)

			require.Equal(t, "defaults", a.group)
			require.True(t, a.locked)

			if r.failUpdate {
				require.Empty(t, a.operations)
			}

			// Retry after removing the injected failure.
			r.failUpdate = false
			r.failCommit = false
			a.failGroup = false
			a.failUnlock = false

			rec = subscriptionRequest(
				e, "alice", "test-token", body,
			)

			require.Equal(
				t, http.StatusOK, rec.Code, rec.Body.String(),
			)

			require.Equal(t, "premium", r.account.Group)
			require.False(t, r.account.IsLocked)
			require.False(t, a.locked)
		})
	}
}
