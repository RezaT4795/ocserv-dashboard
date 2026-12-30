package units

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	gatewaycontroller "github.com/mmtaee/ocserv-dashboard/backend/internal/services/admin_api/gateway"
	customerapi "github.com/mmtaee/ocserv-dashboard/backend/internal/services/customer_api"
	gatewayusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/gateway"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/cisco"
	customerusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/customer_api"
	"github.com/mmtaee/ocserv-dashboard/backend/pkg/middlewares"
	"github.com/stretchr/testify/require"
)

func gatewayCiscoRequest(
	f *gatewayStatusFixture,
	systems gatewayusecase.SystemLookup,
	username string,
	authorization string,
) *httptest.ResponseRecorder {
	p := f.provisioning

	uc := gatewayusecase.New(
		p, p, p, f, "", systems, "secret",
	)

	e := echo.New()

	e.Group(
		"/api/gateway",
		middlewares.GatewayTokenMiddleware("test-token"),
	).POST(
		"/users/:username/cisco-setup",
		gatewaycontroller.New(uc).CiscoSetup,
	)

	req := httptest.NewRequest(
		http.MethodPost,
		"https://panel.example.com/api/gateway/users/"+
			username+"/cisco-setup",
		nil,
	)

	req.Header.Set(echo.HeaderAuthorization, authorization)

	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	return rec
}

type gatewayCiscoSystemFailure struct{}

func (gatewayCiscoSystemFailure) System(
	context.Context,
) (*models.System, error) {
	return nil, errors.New("internal repository failure")
}

func TestGatewayCiscoSetupAccess(t *testing.T) {
	t.Setenv("PUBLIC_API_BASE_URL", "")

	for _, tc := range []struct {
		name          string
		username      string
		authorization string
		change        func(*gatewayStatusFixture)
		code          int
	}{
		{
			"missing token",
			"alice", "", nil, 401,
		},
		{
			"wrong token",
			"alice", "Bearer wrong", nil, 401,
		},
		{
			"invalid username",
			"a", "Bearer test-token", nil, 400,
		},
		{
			"missing user",
			"bob", "Bearer test-token", nil, 404,
		},
		{
			"other owner",
			"alice", "Bearer test-token",
			func(f *gatewayStatusFixture) {
				f.account.OwnerID = 99
			},
			404,
		},
		{
			"locked",
			"alice", "Bearer test-token",
			func(f *gatewayStatusFixture) {
				f.account.IsLocked = true
			},
			400,
		},
		{
			"expired",
			"alice", "Bearer test-token",
			func(f *gatewayStatusFixture) {
				expiry := time.Now().Add(-time.Hour)
				f.account.ExpireAt = &expiry
			},
			400,
		},
		{
			"deactivated",
			"alice", "Bearer test-token",
			func(f *gatewayStatusFixture) {
				now := time.Now()
				f.account.DeactivatedAt = &now
			},
			400,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGatewayStatusFixture()
			f.account.ExpireAt = nil

			if tc.change != nil {
				tc.change(f)
			}

			rec := gatewayCiscoRequest(
				f,
				customerSystemRepository{},
				tc.username,
				tc.authorization,
			)

			require.Equal(
				t, tc.code, rec.Code, rec.Body.String(),
			)
			require.NotContains(
				t, rec.Body.String(), f.account.Password,
			)
			require.Empty(t, f.provisioning.created)
		})
	}

	f := newGatewayStatusFixture()
	f.account.ExpireAt = nil

	rec := gatewayCiscoRequest(
		f,
		gatewayCiscoSystemFailure{},
		"alice",
		"Bearer test-token",
	)

	require.Equal(
		t, http.StatusInternalServerError, rec.Code,
	)
	require.NotContains(
		t, rec.Body.String(), "internal repository failure",
	)
}

type ciscoTestCertificateStore struct {
	customerRuntime
	path string
}

func (s *ciscoTestCertificateStore) CertificatePath(
	string,
) (string, error) {
	return s.path, nil
}

func TestGatewayCiscoSetupAndLaunchers(t *testing.T) {
	t.Setenv(
		"PUBLIC_API_BASE_URL",
		"https://panel.example.com",
	)

	f := newGatewayStatusFixture()
	f.account.ExpireAt = nil

	rec := gatewayCiscoRequest(
		f,
		customerSystemRepository{},
		"alice",
		"Bearer test-token",
	)

	require.Equal(
		t, http.StatusOK, rec.Code, rec.Body.String(),
	)
	require.Equal(
		t, "no-store", rec.Header().Get("Cache-Control"),
	)

	var result gatewayusecase.CiscoSetupResponse

	require.NoError(
		t, json.Unmarshal(rec.Body.Bytes(), &result),
	)

	require.Equal(t, f.account.Password, result.CertificatePassword)
	require.Equal(t, "VPN", result.ConnectionName)
	require.Equal(t, "vpn.example.com", result.ServerAddress)
	require.Equal(t, 443, result.ServerPort)

	require.WithinDuration(
		t,
		time.Now().Add(cisco.CertificateTokenTTL),
		result.ExpiresAt,
		2*time.Second,
	)

	token := ciscoTokenFromImportURI(
		t, result.CertificateImportURI,
	)

	claims, err := cisco.ParseCertificateToken(
		token, time.Now(), "secret",
	)

	require.NoError(t, err)
	require.Equal(t, f.account.ID, claims.UserID)
	require.Equal(t, f.account.Username, claims.Username)
	require.Equal(t, claims.Expires, result.ExpiresAt.Unix())

	base := "https://panel.example.com/api/customers/setup/cisco/"

	require.Equal(
		t,
		base+"launch/certificate/"+token,
		result.CertificateImportURL,
	)
	require.Equal(
		t,
		base+"launch/connection/"+token,
		result.ConnectionCreateURL,
	)

	// Exercise the real customer router in Cisco-only mode.
	users := &customerUserRepository{
		users: map[string]*models.OcservUser{
			"alice": f.account,
		},
	}

	store := &ciscoTestCertificateStore{
		path: filepath.Join(t.TempDir(), "alice.p12"),
	}

	require.NoError(
		t,
		os.WriteFile(
			store.path,
			[]byte("test certificate"),
			0600,
		),
	)

	uc := customerusecase.New(
		customerSystemRepository{},
		users,
		store,
		"secret",
		store,
	)

	e := echo.New()

	customerapi.NewWithUsecase(
		uc, false,
	).Register(e.Group("/api"))

	for _, tc := range []struct {
		link string
		uri  string
	}{
		{
			result.CertificateImportURL,
			result.CertificateImportURI,
		},
		{
			result.ConnectionCreateURL,
			result.ConnectionCreateURI,
		},
	} {
		rec := httptest.NewRecorder()

		e.ServeHTTP(
			rec,
			httptest.NewRequest(
				http.MethodGet, tc.link, nil,
			),
		)

		require.Equal(t, http.StatusFound, rec.Code)
		require.Equal(t, tc.uri, rec.Header().Get("Location"))
		require.Equal(
			t, "no-store", rec.Header().Get("Cache-Control"),
		)
		require.Equal(
			t, "no-referrer", rec.Header().Get("Referrer-Policy"),
		)
	}

	rec = httptest.NewRecorder()

	e.ServeHTTP(
		rec,
		httptest.NewRequest(
			http.MethodGet,
			base+"certificate/"+token,
			nil,
		),
	)

	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "test certificate", rec.Body.String())
	require.Contains(
		t, rec.Header().Get("Content-Disposition"), "alice.p12",
	)
	require.Equal(
		t, "application/x-pkcs12", rec.Header().Get("Content-Type"),
	)

	// The authenticated download routes use the same file response helper.
	login, err := uc.Login(
		context.Background(),
		customerusecase.Credentials{
			Username: f.account.Username,
			Password: f.account.Password,
		},
	)
	require.NoError(t, err)

	full := echo.New()

	customerapi.NewWithUsecase(
		uc, true,
	).Register(full.Group("/api"))

	for _, path := range []string{
		"/api/customers/certificate",
		"/api/customers/setup/cisco/certificate",
	} {
		req := httptest.NewRequest(
			http.MethodGet, path, nil,
		)

		req.Header.Set(
			echo.HeaderAuthorization,
			"Bearer "+login.Token,
		)

		rec := httptest.NewRecorder()
		full.ServeHTTP(rec, req)

		require.Equal(
			t, http.StatusOK, rec.Code, rec.Body.String(),
		)
		require.Equal(t, "test certificate", rec.Body.String())
		require.Equal(
			t, "no-store", rec.Header().Get("Cache-Control"),
		)
	}

	paths := make(map[string]bool)

	for _, route := range e.Router().Routes() {
		paths[route.Method+" "+route.Path] = true
	}

	require.False(t, paths["POST /api/customers/login"])
	require.False(t, paths["GET /api/customers/summary"])
	require.False(t, paths["GET /api/customers/setup/cisco"])
	require.False(t, paths["GET /api/customers/setup/cisco/certificate"])

	// A new account ID must invalidate all three previously issued URLs.
	f.account.ID++

	for _, link := range []string{
		result.CertificateImportURL,
		result.ConnectionCreateURL,
		base + "certificate/" + token,
	} {
		rec := httptest.NewRecorder()

		e.ServeHTTP(
			rec,
			httptest.NewRequest(
				http.MethodGet, link, nil,
			),
		)

		require.Equal(t, http.StatusUnauthorized, rec.Code)
		require.Empty(t, rec.Header().Get("Location"))
	}
}

func TestCiscoLauncherRejectsInvalidTokens(t *testing.T) {
	t.Setenv(
		"PUBLIC_API_BASE_URL",
		"https://panel.example.com",
	)

	uc, _, _ := newCustomerUsecase()

	e := echo.New()

	customerapi.NewWithUsecase(
		uc, true,
	).Register(e.Group("/api"))

	expired, err := cisco.CreateCertificateToken(
		1,
		"alice",
		time.Now().Add(-time.Minute),
		"secret",
	)

	require.NoError(t, err)

	for _, kind := range []string{
		"certificate",
		"connection",
	} {
		for _, token := range []string{"invalid", expired} {
			req := httptest.NewRequest(
				http.MethodGet,
				"/api/customers/setup/cisco/launch/"+
					kind+"/"+token,
				nil,
			)

			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)

			require.Equal(
				t, http.StatusUnauthorized, rec.Code,
			)
			require.Empty(t, rec.Header().Get("Location"))
			require.Equal(
				t, "no-store", rec.Header().Get("Cache-Control"),
			)
		}
	}
}
