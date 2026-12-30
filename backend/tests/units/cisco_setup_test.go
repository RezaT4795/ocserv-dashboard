package units

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/mmtaee/ocserv-dashboard/backend/config"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/user"
	ciscoservice "github.com/mmtaee/ocserv-dashboard/backend/internal/services/cisco"
	customerapi "github.com/mmtaee/ocserv-dashboard/backend/internal/services/customer_api"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/cisco"
	customerusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/customer_api"
	"github.com/stretchr/testify/require"
)

func TestCiscoCertificateToken(t *testing.T) {
	now := time.Date(
		2026, 12, 30, 12, 0, 0, 0, time.UTC,
	)

	expires := now.Add(cisco.CertificateTokenTTL)

	token, err := cisco.CreateCertificateToken(
		42, "alice", expires, "secret",
	)
	require.NoError(t, err)

	claims, err := cisco.ParseCertificateToken(
		token, now, "secret",
	)
	require.NoError(t, err)
	require.Equal(t, uint(42), claims.UserID)
	require.Equal(t, "alice", claims.Username)
	require.Equal(t, expires.Unix(), claims.Expires)

	parts := strings.Split(token, ".")

	for _, invalid := range []string{
		"",
		"malformed",
		parts[0] + ".invalid",
		"invalid." + parts[1],
	} {
		_, err := cisco.ParseCertificateToken(
			invalid, now, "secret",
		)
		require.ErrorIs(t, err, cisco.ErrInvalidToken)
	}

	_, err = cisco.ParseCertificateToken(
		token, expires, "secret",
	)
	require.ErrorIs(t, err, cisco.ErrInvalidToken)

	_, err = cisco.ParseCertificateToken(
		token, now, "wrong-secret",
	)
	require.ErrorIs(t, err, cisco.ErrInvalidToken)

	_, err = cisco.CreateCertificateToken(
		0, "alice", expires, "secret",
	)
	require.Error(t, err)

	_, err = cisco.CreateCertificateToken(
		42, "alice", expires, "",
	)
	require.Error(t, err)
}

func TestCiscoPublicAPIBaseURL(t *testing.T) {
	t.Setenv("PUBLIC_API_BASE_URL", "")

	req := httptest.NewRequest(
		http.MethodGet,
		"http://panel.example.com:3443/",
		nil,
	)

	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set(
		"X-Forwarded-Host",
		"untrusted.example.com",
	)

	require.Equal(
		t,
		"https://panel.example.com:3443",
		ciscoservice.PublicAPIBaseURL(req),
	)

	t.Setenv(
		"PUBLIC_API_BASE_URL",
		"https://configured.example.com",
	)

	require.Equal(
		t,
		"https://configured.example.com",
		ciscoservice.PublicAPIBaseURL(req),
	)

	for _, invalid := range []string{
		"http://panel.example.com",
		"https://",
		"https://user@panel.example.com",
		"https://panel.example.com/path",
		"https://panel.example.com?x=y",
	} {
		_, err := cisco.BuildCertificateImportURI(
			invalid, "token",
		)
		require.Error(t, err)
	}
}

func ciscoTokenFromImportURI(
	t *testing.T,
	uri string,
) string {
	t.Helper()

	parsed, err := url.Parse(uri)
	require.NoError(t, err)
	require.Equal(t, "anyconnect", parsed.Scheme)
	require.Equal(t, "import", parsed.Host)
	require.Equal(t, "pkcs12", parsed.Query().Get("type"))

	download, err := url.Parse(parsed.Query().Get("uri"))
	require.NoError(t, err)
	require.Equal(t, "https", download.Scheme)
	require.Equal(t, "panel.example.com", download.Host)

	token, found := strings.CutPrefix(
		download.Path,
		"/api/customers/setup/cisco/certificate/",
	)

	require.True(t, found)
	require.NotEmpty(t, token)

	return token
}

func TestCiscoCustomerSignedDownload(t *testing.T) {
	ctx := context.Background()

	usecase, users, _ := newCustomerUsecase()

	setup, err := usecase.CiscoSetup(
		ctx, "alice", "https://panel.example.com",
	)
	require.NoError(t, err)
	require.Equal(t, "correct", setup.CertificatePassword)

	token := ciscoTokenFromImportURI(
		t, setup.CertificateImportURI,
	)

	path, username, err := usecase.CiscoCertificatePathByToken(
		ctx, token,
	)
	require.NoError(t, err)
	require.Equal(t, "alice", username)
	require.Equal(t, "/tmp/alice.p12", path)

	login, err := usecase.Login(
		ctx,
		customerusecase.Credentials{
			Username: "alice",
			Password: "correct",
		},
	)
	require.NoError(t, err)

	_, _, err = usecase.CiscoCertificatePathByToken(
		ctx, login.Token,
	)
	require.ErrorIs(t, err, cisco.ErrInvalidToken)

	_, err = usecase.AuthenticateToken(ctx, token)
	require.ErrorIs(t, err, customerusecase.ErrInvalidToken)

	// A replacement account with the same username
	// must not inherit old links.
	users.users["alice"].ID = 99

	_, _, err = usecase.CiscoCertificatePathByToken(
		ctx, token,
	)
	require.ErrorIs(t, err, cisco.ErrInvalidToken)

	delete(users.users, "alice")

	_, _, err = usecase.CiscoCertificatePathByToken(
		ctx, token,
	)
	require.ErrorIs(t, err, cisco.ErrInvalidToken)
}

func TestCiscoCustomerSignedDownloadRejectsInactiveAccounts(
	t *testing.T,
) {
	for _, tc := range []struct {
		name   string
		change func(*models.OcservUser)
	}{
		{
			"locked",
			func(account *models.OcservUser) {
				account.IsLocked = true
			},
		},
		{
			"deactivated",
			func(account *models.OcservUser) {
				now := time.Now()
				account.DeactivatedAt = &now
			},
		},
		{
			"expired",
			func(account *models.OcservUser) {
				now := time.Now().Add(-time.Hour)
				account.ExpireAt = &now
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()

			usecase, users, _ := newCustomerUsecase()

			setup, err := usecase.CiscoSetup(
				ctx,
				"alice",
				"https://panel.example.com",
			)
			require.NoError(t, err)

			token := ciscoTokenFromImportURI(
				t, setup.CertificateImportURI,
			)

			tc.change(users.users["alice"])

			_, _, err = usecase.CiscoCertificatePathByToken(
				ctx, token,
			)
			require.ErrorIs(t, err, cisco.ErrInvalidToken)

			_, err = usecase.CiscoSetup(
				ctx, "alice", "https://panel.example.com",
			)
			require.Error(t, err)
		})
	}
}

type ciscoMissingCertificate struct {
	customerRuntime
	enabled bool
	created int
}

func (r *ciscoMissingCertificate) CertificateStatus(
	string,
) user.CertificateStatus {
	return user.CertificateStatus{
		Enabled:   r.enabled,
		Available: r.enabled,
	}
}

func (*ciscoMissingCertificate) CertificatePath(
	string,
) (string, error) {
	return "", errors.New("certificate not found")
}

func (r *ciscoMissingCertificate) CreateCertificate(
	string,
	string,
) error {
	r.created++
	return nil
}

func TestCiscoCustomerSignedDownloadNeverCreatesCertificates(
	t *testing.T,
) {
	ctx := context.Background()

	_, users, _ := newCustomerUsecase()

	runtime := &ciscoMissingCertificate{}

	usecase := customerusecase.New(
		customerSystemRepository{},
		users,
		runtime,
		"secret",
		runtime,
	)

	setup, err := usecase.CiscoSetup(
		ctx, "alice", "https://panel.example.com",
	)
	require.NoError(t, err)

	token := ciscoTokenFromImportURI(
		t, setup.CertificateImportURI,
	)

	for _, enabled := range []bool{false, true} {
		runtime.enabled = enabled

		_, _, err = usecase.CiscoCertificatePathByToken(
			ctx, token,
		)
		require.Error(t, err)
		require.Zero(t, runtime.created)
	}
}

func TestCiscoCustomerAuthenticatedDownloadDoesNotCreateForInactiveAccount(
	t *testing.T,
) {
	ctx := context.Background()

	_, users, _ := newCustomerUsecase()
	users.users["alice"].IsLocked = true

	runtime := &ciscoMissingCertificate{}

	usecase := customerusecase.New(
		customerSystemRepository{},
		users,
		runtime,
		"secret",
		runtime,
	)

	_, _, err := usecase.CiscoCertificatePath(ctx, "alice")

	require.Error(t, err)
	require.Zero(t, runtime.created)
}

func TestCiscoCustomerCertificateRouteAuthentication(t *testing.T) {
	e := echo.New()

	customerapi.New(&config.Config{
		SecretKey:          "secret",
		CustomerAPIEnabled: true,
	}).Register(e.Group("/api"))

	for _, path := range []string{
		"/api/customers/setup/cisco",
		"/api/customers/setup/cisco/certificate",
		"/api/customers/setup/cisco/certificate/invalid-token",
	} {
		req := httptest.NewRequest(
			http.MethodGet, path, nil,
		)

		rec := httptest.NewRecorder()

		e.ServeHTTP(rec, req)

		require.Equal(
			t, http.StatusUnauthorized, rec.Code, path,
		)

		if strings.HasSuffix(path, "/invalid-token") {
			require.Contains(
				t,
				rec.Body.String(),
				"invalid Cisco setup token",
			)

			require.Equal(
				t,
				"no-store",
				rec.Header().Get("Cache-Control"),
			)
		}
	}
}
