package units

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	gatewaycontroller "github.com/mmtaee/ocserv-dashboard/backend/internal/services/admin_api/gateway"
	gatewayusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/gateway"
	"github.com/mmtaee/ocserv-dashboard/backend/pkg/middlewares"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

const gatewayGiB int64 = 1 << 30

type gatewayStatusFixture struct {
	provisioning *gatewayProvisioningFixture
	account      *models.OcservUser
	findErr      error
	monthlyErr   error
	findCalls    int
	monthlyCalls int
	monthlyID    uint
	monthlyReset *time.Time
}

func newGatewayStatusFixture() *gatewayStatusFixture {
	expiry := time.Date(
		2027, 1, 31, 0, 0, 0, 0, time.UTC,
	)

	reset := time.Date(
		2026, 12, 10, 0, 0, 0, 0, time.UTC,
	)

	return &gatewayStatusFixture{
		provisioning: newGatewayProvisioningFixture(),
		account: &models.OcservUser{
			ID:           42,
			OwnerID:      7,
			Username:     "alice",
			Password:     "secret-password",
			Group:        "premium",
			ExpiryMode:   models.ExpiryModeFixed,
			ExpireAt:     &expiry,
			TrafficType:  models.TotallyRxTx,
			TrafficSize:  10 * gatewayGiB,
			RunningRx:    int(2 * gatewayGiB),
			RunningTx:    int(3 * gatewayGiB),
			UsageResetAt: &reset,
		},
	}
}

func (f *gatewayStatusFixture) FindUser(
	_ context.Context,
	username string,
) (*models.OcservUser, error) {
	f.findCalls++

	if f.findErr != nil {
		return nil, f.findErr
	}

	if f.account == nil || f.account.Username != username {
		return nil, gorm.ErrRecordNotFound
	}

	return f.account, nil
}

func (f *gatewayStatusFixture) CurrentMonthTotals(
	_ context.Context,
	id uint,
	reset *time.Time,
) (int, int, error) {
	f.monthlyCalls++
	f.monthlyID = id
	f.monthlyReset = reset

	return int(gatewayGiB / 2),
		int(gatewayGiB),
		f.monthlyErr
}

func gatewayStatusRequest(
	f *gatewayStatusFixture,
	username string,
	token string,
	authorization string,
) *httptest.ResponseRecorder {
	e := echo.New()

	p := f.provisioning

	uc := gatewayusecase.New(p, p, p, f, "", nil, "")
	controller := gatewaycontroller.New(uc)

	e.Group(
		"/api/gateway",
		middlewares.GatewayTokenMiddleware(token),
	).GET("/users/:username/status", controller.UserStatus)

	req := httptest.NewRequest(
		http.MethodGet,
		"/api/gateway/users/"+username+"/status",
		nil,
	)

	req.Header.Set(
		echo.HeaderAuthorization,
		authorization,
	)

	rec := httptest.NewRecorder()

	e.ServeHTTP(rec, req)

	return rec
}

func TestGatewayUserStatusContract(t *testing.T) {
	f := newGatewayStatusFixture()

	rec := gatewayStatusRequest(
		f, "alice", "test-token", "Bearer test-token",
	)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	require.JSONEq(t, `{
		"remote_user_id":"42",
		"username":"alice",
		"group":"premium",
		"active":true,
		"locked":false,
		"deactivated":false,
		"unlimited":false,
		"expire_at":"2027-01-31",
		"traffic_type":"TotallyRxTx",
		"traffic_limit_gb":10,
		"traffic_consumed_gb":5,
		"traffic_remaining_gb":5,
		"rx_gb":2,
		"tx_gb":3,
		"traffic_limit_bytes":10737418240,
		"traffic_consumed_bytes":5368709120,
		"traffic_remaining_bytes":5368709120,
		"rx_bytes":2147483648,
		"tx_bytes":3221225472
	}`, rec.Body.String())

	require.Zero(t, f.monthlyCalls)
}

func TestGatewayUserStatusTrafficModes(t *testing.T) {
	for _, tt := range []struct {
		mode     models.TrafficType
		consumed int64
		monthly  bool
	}{
		{models.TotallyTransmit, 3 * gatewayGiB, false},
		{models.TotallyReceive, 2 * gatewayGiB, false},
		{models.TotallyRxTx, 5 * gatewayGiB, false},
		{models.MonthlyTransmit, gatewayGiB, true},
		{models.MonthlyReceive, gatewayGiB / 2, true},
		{models.MonthlyRxTx, 3 * gatewayGiB / 2, true},
		{models.Free, 5 * gatewayGiB, false},
	} {
		t.Run(string(tt.mode), func(t *testing.T) {
			f := newGatewayStatusFixture()

			f.account.TrafficType = tt.mode

			if tt.mode == models.Free {
				f.account.TrafficSize = 0
			}

			rec := gatewayStatusRequest(
				f, "alice", "test-token", "Bearer test-token",
			)

			require.Equal(
				t, http.StatusOK, rec.Code, rec.Body.String(),
			)

			var result gatewayusecase.UserStatusResponse

			require.NoError(
				t, json.Unmarshal(rec.Body.Bytes(), &result),
			)

			require.Equal(
				t, tt.consumed, result.TrafficConsumedBytes,
			)

			require.Equal(
				t,
				float64(tt.consumed)/float64(gatewayGiB),
				result.TrafficConsumedGB,
			)

			require.Equal(
				t,
				max(int64(0), f.account.TrafficSize-tt.consumed),
				result.TrafficRemainingBytes,
			)

			if tt.monthly {
				require.Equal(t, 1, f.monthlyCalls)
				require.Equal(t, f.account.ID, f.monthlyID)
				require.Equal(t, f.account.UsageResetAt, f.monthlyReset)
				require.Equal(t, gatewayGiB/2, result.RxBytes)
				require.Equal(t, gatewayGiB, result.TxBytes)
			} else {
				require.Zero(t, f.monthlyCalls)
				require.Equal(t, 2*gatewayGiB, result.RxBytes)
				require.Equal(t, 3*gatewayGiB, result.TxBytes)
			}
		})
	}
}

func TestGatewayUserStatusExpiryAndAccess(t *testing.T) {
	for _, tt := range []struct {
		name        string
		mode        models.ExpiryMode
		locked      bool
		deactivated bool
		active      bool
		unlimited   bool
	}{
		{
			"fixed",
			models.ExpiryModeFixed,
			false, false, true, false,
		},
		{
			"locked",
			models.ExpiryModeFixed,
			true, false, false, false,
		},
		{
			"deactivated",
			models.ExpiryModeFixed,
			false, true, false, false,
		},
		{
			"unlimited",
			models.ExpiryModeUnlimited,
			false, false, true, true,
		},
		{
			"first_connection_pending",
			models.ExpiryModeFirstConnection,
			false, false, true, false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newGatewayStatusFixture()

			f.account.ExpiryMode = tt.mode

			if tt.mode != models.ExpiryModeFixed {
				f.account.ExpireAt = nil
			}

			f.account.IsLocked = tt.locked

			if tt.deactivated {
				date := time.Date(
					2027, 2, 1, 0, 0, 0, 0, time.UTC,
				)

				f.account.DeactivatedAt = &date
			}

			f.account.TrafficSize = gatewayGiB

			rec := gatewayStatusRequest(
				f, "alice", "test-token", "Bearer test-token",
			)

			require.Equal(
				t, http.StatusOK, rec.Code, rec.Body.String(),
			)

			var result gatewayusecase.UserStatusResponse

			require.NoError(
				t, json.Unmarshal(rec.Body.Bytes(), &result),
			)

			require.Equal(t, tt.active, result.Active)
			require.Equal(t, tt.locked, result.Locked)
			require.Equal(t, tt.deactivated, result.Deactivated)
			require.Equal(t, tt.unlimited, result.Unlimited)
			require.Zero(t, result.TrafficRemainingBytes)

			if f.account.ExpireAt == nil {
				require.NotContains(
					t, rec.Body.String(), "expire_at",
				)
			}

			if tt.deactivated {
				require.NotNil(t, result.DeactivatedAt)

				require.Equal(
					t, "2027-02-01", *result.DeactivatedAt,
				)
			}
		})
	}
}

func TestGatewayUserStatusRejectsUnauthorized(t *testing.T) {
	for _, tt := range []struct {
		token         string
		authorization string
	}{
		{"test-token", ""},
		{"test-token", "Bearer wrong"},
		{"test-token", "Basic test-token"},
		{"", "Bearer test-token"},
	} {
		f := newGatewayStatusFixture()

		rec := gatewayStatusRequest(
			f, "alice", tt.token, tt.authorization,
		)

		require.Equal(
			t, http.StatusUnauthorized, rec.Code, rec.Body.String(),
		)

		require.Zero(t, f.findCalls)
	}
}

func TestGatewayUserStatusRejectsInvalidOrUnownedUsers(t *testing.T) {
	for _, tt := range []struct {
		name      string
		username  string
		configure func(*gatewayStatusFixture)
		want      int
	}{
		{
			"invalid_username",
			"bad:name",
			func(f *gatewayStatusFixture) {},
			http.StatusBadRequest,
		},
		{
			"missing_user",
			"missing",
			func(f *gatewayStatusFixture) {},
			http.StatusNotFound,
		},
		{
			"different_owner",
			"alice",
			func(f *gatewayStatusFixture) {
				f.account.OwnerID = 8
			},
			http.StatusNotFound,
		},
		{
			"missing_owner",
			"alice",
			func(f *gatewayStatusFixture) {
				f.provisioning.owner = nil
			},
			http.StatusInternalServerError,
		},
		{
			"superadmin_owner",
			"alice",
			func(f *gatewayStatusFixture) {
				f.provisioning.owner.Superadmin = true
			},
			http.StatusInternalServerError,
		},
		{
			"lookup_failure",
			"alice",
			func(f *gatewayStatusFixture) {
				f.findErr = errors.New("private database detail")
			},
			http.StatusInternalServerError,
		},
		{
			"usage_failure",
			"alice",
			func(f *gatewayStatusFixture) {
				f.account.TrafficType = models.MonthlyRxTx

				f.monthlyErr = errors.New(
					"private database detail",
				)
			},
			http.StatusInternalServerError,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newGatewayStatusFixture()

			tt.configure(f)

			rec := gatewayStatusRequest(
				f, tt.username, "test-token", "Bearer test-token",
			)

			require.Equal(t, tt.want, rec.Code, rec.Body.String())

			require.NotContains(
				t, rec.Body.String(), "private database detail",
			)

			require.NotContains(
				t, rec.Body.String(), "secret-password",
			)

			if tt.name != "usage_failure" {
				require.Zero(t, f.monthlyCalls)
			}
		})
	}
}
