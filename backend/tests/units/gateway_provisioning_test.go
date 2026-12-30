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
	"github.com/mmtaee/ocserv-dashboard/backend/internal/authz"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	gatewaycontroller "github.com/mmtaee/ocserv-dashboard/backend/internal/services/admin_api/gateway"
	gatewayusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/gateway"
	ocservuser "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/users"
	"github.com/mmtaee/ocserv-dashboard/backend/pkg/middlewares"
	"github.com/stretchr/testify/require"
)

type gatewayProvisioningFixture struct {
	owner     *models.User
	ownerName string
	groups    []string
	created   *models.OcservUser
	createErr error
}

func (f *gatewayProvisioningFixture) GetByUsername(
	_ context.Context,
	name string,
) (*models.User, error) {
	f.ownerName = name
	return f.owner, nil
}

func (f *gatewayProvisioningFixture) ExistingNames(
	_ context.Context,
	_ []string,
) ([]string, error) {
	return f.groups, nil
}

func (f *gatewayProvisioningFixture) Create(
	_ context.Context,
	account *models.OcservUser,
) (*models.OcservUser, error) {
	account.ID = 42
	f.created = account
	return account, f.createErr
}

func (f *gatewayProvisioningFixture) UpdateSubscription(
	context.Context,
	authz.Principal,
	uint,
	ocservuser.SubscriptionUpdate,
) (*models.OcservUser, error) {
	return nil, errors.New("unexpected subscription update")
}

func newGatewayProvisioningFixture() *gatewayProvisioningFixture {
	return &gatewayProvisioningFixture{
		owner: &models.User{
			ID:       7,
			Username: "gateway",
		},
		groups: []string{"premium"},
	}
}

func createGatewayRequest(
	f *gatewayProvisioningFixture,
	configuredToken string,
	authorization string,
	body string,
) *httptest.ResponseRecorder {
	e := echo.New()

	uc := gatewayusecase.New(f, f, f, nil, "", nil, "")
	controller := gatewaycontroller.New(uc)

	e.Group(
		"/api/gateway",
		middlewares.GatewayTokenMiddleware(configuredToken),
	).POST("/users", controller.CreateUser)

	req := httptest.NewRequest(
		http.MethodPost,
		"/api/gateway/users",
		strings.NewReader(body),
	)

	req.Header.Set(
		echo.HeaderContentType,
		echo.MIMEApplicationJSON,
	)

	req.Header.Set(
		echo.HeaderAuthorization,
		authorization,
	)

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	return rec
}

const gatewayCreateBody = `{
	"username":"alice",
	"password":"sample-password",
	"group":"premium",
	"unlimited":false,
	"expire_at":"2027-01-31",
	"traffic_type":"TotallyRxTx",
	"traffic_limit_gb":20
}`

func TestGatewayCreateUserContract(t *testing.T) {
	f := newGatewayProvisioningFixture()

	rec := createGatewayRequest(
		f,
		"test-token",
		"Bearer test-token",
		gatewayCreateBody,
	)

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Equal(t, "gateway", f.ownerName)
	require.NotNil(t, f.created)
	require.Equal(t, uint(7), f.created.OwnerID)
	require.Equal(t, models.ExpiryModeFixed, f.created.ExpiryMode)

	expiry := time.Date(
		2027,
		time.January,
		31,
		0, 0, 0, 0,
		time.UTC,
	)

	require.Equal(t, &expiry, f.created.ExpireAt)
	require.Equal(t, int64(20)<<30, f.created.TrafficSize)
	require.Equal(
		t,
		"created via external gateway",
		f.created.Description,
	)

	require.JSONEq(t, `{
		"remote_user_id":"42",
		"username":"alice",
		"password":"sample-password",
		"group":"premium",
		"unlimited":false,
		"expire_at":"2027-01-31",
		"traffic_type":"TotallyRxTx",
		"traffic_limit_gb":20
	}`, rec.Body.String())
}

func TestGatewayCreateUserUnlimitedFree(t *testing.T) {
	f := newGatewayProvisioningFixture()

	body := `{
		"username":"alice",
		"password":"sample-password",
		"group":"defaults",
		"unlimited":true,
		"traffic_type":"Free",
		"traffic_limit_gb":20
	}`

	rec := createGatewayRequest(
		f,
		"test-token",
		"Bearer test-token",
		body,
	)

	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	require.Equal(t, models.ExpiryModeUnlimited, f.created.ExpiryMode)
	require.Nil(t, f.created.ExpireAt)
	require.Zero(t, f.created.TrafficSize)

	var response map[string]any

	require.NoError(
		t,
		json.Unmarshal(rec.Body.Bytes(), &response),
	)

	require.Equal(t, true, response["unlimited"])
	require.EqualValues(t, 0, response["traffic_limit_gb"])
	require.NotContains(t, response, "expire_at")
}

func TestGatewayCreateUserRejectsInvalidToken(t *testing.T) {
	for _, tc := range []struct {
		name, configured, authorization string
	}{
		{"missing header", "test-token", ""},
		{"wrong token", "test-token", "Bearer wrong-token"},
		{"wrong scheme", "test-token", "Basic test-token"},
		{"disabled", "", "Bearer test-token"},
		{"empty bearer", "test-token", "Bearer "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGatewayProvisioningFixture()

			rec := createGatewayRequest(
				f,
				tc.configured,
				tc.authorization,
				gatewayCreateBody,
			)

			require.Equal(t, http.StatusUnauthorized, rec.Code)
			require.Empty(t, f.ownerName)
			require.Nil(t, f.created)
		})
	}
}

func TestGatewayCreateUserRejectsInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name, old, updated string
	}{
		{
			"missing expiry",
			`"expire_at":"2027-01-31"`,
			`"expire_at":null`,
		},
		{
			"invalid expiry",
			"2027-01-31",
			"2027-02-31",
		},
		{
			"path username",
			`"alice"`,
			`"../alice"`,
		},
		{
			"path group",
			`"premium"`,
			`"../premium"`,
		},
		{
			"unknown group",
			`"premium"`,
			`"unknown"`,
		},
		{
			"invalid traffic",
			`"TotallyRxTx"`,
			`"unsupported"`,
		},
		{
			"invalid limit",
			`"traffic_limit_gb":20`,
			`"traffic_limit_gb":100001`,
		},
		{
			"invalid password",
			`"sample-password"`,
			`"first\nsecond"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGatewayProvisioningFixture()

			body := strings.Replace(
				gatewayCreateBody,
				tc.old,
				tc.updated,
				1,
			)

			rec := createGatewayRequest(
				f,
				"test-token",
				"Bearer test-token",
				body,
			)

			require.Equal(
				t,
				http.StatusBadRequest,
				rec.Code,
				rec.Body.String(),
			)

			require.Nil(t, f.created)
		})
	}
}

func TestGatewayCreateUserRequiresRestrictedOwner(t *testing.T) {
	for _, owner := range []*models.User{
		nil,
		{ID: 1, Username: "admin", Superadmin: true},
	} {
		f := newGatewayProvisioningFixture()
		f.owner = owner

		rec := createGatewayRequest(
			f,
			"test-token",
			"Bearer test-token",
			gatewayCreateBody,
		)

		require.Equal(
			t,
			http.StatusBadRequest,
			rec.Code,
			rec.Body.String(),
		)

		require.Nil(t, f.created)
	}

	f := newGatewayProvisioningFixture()
	uc := gatewayusecase.New(f, f, f, nil, "breeze", nil, "")
	date := "2027-01-31"

	f.owner = &models.User{
		ID:       9,
		Username: "breeze",
	}

	_, err := uc.CreateUser(
		context.Background(),
		gatewayusecase.CreateUserData{
			Username:       "alice",
			Password:       "sample-password",
			Group:          "premium",
			ExpireAt:       &date,
			TrafficType:    models.TotallyRxTx,
			TrafficLimitGB: 20,
		},
	)

	require.NoError(t, err)
	require.Equal(t, "breeze", f.ownerName)
	require.Equal(t, uint(9), f.created.OwnerID)
}

func TestGatewayCreateUserDoesNotExposeCommandError(t *testing.T) {
	f := newGatewayProvisioningFixture()

	f.createErr = errors.New(
		"certificate command failed: pass:sample-password",
	)

	rec := createGatewayRequest(
		f,
		"test-token",
		"Bearer test-token",
		gatewayCreateBody,
	)

	require.Equal(t, http.StatusBadRequest, rec.Code)

	require.Contains(
		t,
		rec.Body.String(),
		"failed to create ocserv user",
	)

	require.NotContains(
		t,
		rec.Body.String(),
		"sample-password",
	)
}

func (f *gatewayProvisioningFixture) DeleteUser(
	context.Context,
	authz.Principal,
	uint,
) error {
	return errors.New("unexpected user deletion")
}
