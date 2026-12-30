package cisco

import (
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	ocservuser "github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/user"
)

const CertificateTokenTTL = 10 * time.Minute

const (
	certificateDownloadPath = "/api/customers/setup/cisco/certificate/"
	certificateLaunchPath   = "/api/customers/setup/cisco/launch/certificate/"
	connectionLaunchPath    = "/api/customers/setup/cisco/launch/connection/"
)

type Setup struct {
	CertificateImportURI string
	CertificateImportURL string
	ConnectionCreateURI  string
	ConnectionCreateURL  string
	CertificatePassword  string
	ConnectionName       string
	ServerAddress        string
	ServerPort           int
	ExpiresAt            time.Time
}

func AccountAvailable(
	account *models.OcservUser,
	now time.Time,
) bool {
	return account != nil &&
		account.ID != 0 &&
		!account.IsLocked &&
		account.DeactivatedAt == nil &&
		(account.ExpireAt == nil || now.Before(*account.ExpireAt))
}

func BuildSetup(
	account *models.OcservUser,
	system *models.System,
	publicBaseURL string,
	secretKey string,
	now time.Time,
) (Setup, error) {
	if !AccountAvailable(account, now) {
		return Setup{}, errors.New("account is inactive")
	}

	connectionName, err := ocservuser.NormalizeProfileConnectionName(
		system.ClientProfileConnectionName,
	)
	if err != nil {
		return Setup{}, err
	}

	serverAddress, err := ocservuser.NormalizeProfileServerAddress(
		system.ClientProfileServerAddress,
	)
	if err != nil {
		return Setup{}, err
	}

	serverPort, err := ocservuser.NormalizeProfileServerPort(
		system.ClientProfileServerPort,
	)
	if err != nil {
		return Setup{}, err
	}

	expiresAt := now.Add(CertificateTokenTTL).Truncate(time.Second)

	token, err := CreateCertificateToken(
		account.ID,
		account.Username,
		expiresAt,
		secretKey,
	)
	if err != nil {
		return Setup{}, err
	}

	certificateURI, err := BuildCertificateImportURI(
		publicBaseURL,
		token,
	)
	if err != nil {
		return Setup{}, err
	}

	connectionURI, err := ocservuser.BuildAnyConnectCreateURI(
		connectionName,
		serverAddress,
		serverPort,
		account.Username,
	)
	if err != nil {
		return Setup{}, err
	}

	certificateLaunchURL, err := buildPublicSetupURL(
		publicBaseURL,
		certificateLaunchPath,
		token,
	)
	if err != nil {
		return Setup{}, err
	}

	connectionLaunchURL, err := buildPublicSetupURL(
		publicBaseURL,
		connectionLaunchPath,
		token,
	)
	if err != nil {
		return Setup{}, err
	}

	return Setup{
		CertificateImportURI: certificateURI,
		CertificateImportURL: certificateLaunchURL,
		ConnectionCreateURI:  connectionURI,
		ConnectionCreateURL:  connectionLaunchURL,
		CertificatePassword:  account.Password,
		ConnectionName:       connectionName,
		ServerAddress:        serverAddress,
		ServerPort:           serverPort,
		ExpiresAt:            expiresAt,
	}, nil
}

func BuildCertificateImportURI(
	publicBaseURL string,
	token string,
) (string, error) {
	downloadURL, err := buildPublicSetupURL(
		publicBaseURL,
		certificateDownloadPath,
		token,
	)
	if err != nil {
		return "", err
	}

	return ocservuser.BuildAnyConnectImportURI(downloadURL)
}

func buildPublicSetupURL(
	publicBaseURL string,
	path string,
	token string,
) (string, error) {
	base, err := url.Parse(strings.TrimSpace(publicBaseURL))

	if err != nil ||
		base.Scheme != "https" ||
		base.Hostname() == "" ||
		base.User != nil ||
		base.RawQuery != "" ||
		base.ForceQuery ||
		base.Fragment != "" ||
		(base.Path != "" && base.Path != "/") {
		return "", errors.New(
			"public API base URL must be an HTTPS origin",
		)
	}

	return strings.TrimRight(base.String(), "/") +
		path +
		url.PathEscape(token), nil
}
