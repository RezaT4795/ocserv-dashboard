package gateway

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/cisco"
)

var ErrCiscoSetupUnavailable = errors.New(
	"gateway Cisco setup is unavailable",
)

type CiscoSetupResponse struct {
	CertificateImportURI string    `json:"certificate_import_uri"`
	CertificateImportURL string    `json:"certificate_import_url"`
	ConnectionCreateURI  string    `json:"connection_create_uri"`
	ConnectionCreateURL  string    `json:"connection_create_url"`
	CertificatePassword  string    `json:"certificate_password"`
	ConnectionName       string    `json:"connection_name"`
	ServerAddress        string    `json:"server_address"`
	ServerPort           int       `json:"server_port"`
	ExpiresAt            time.Time `json:"expires_at"`
}

func (u *Usecase) CiscoSetup(
	ctx context.Context,
	username string,
	publicBaseURL string,
) (*CiscoSetupResponse, error) {
	_, account, err := u.ownedUser(ctx, username)
	if err != nil {
		return nil, err
	}

	if u.systems == nil ||
		strings.TrimSpace(u.secretKey) == "" {
		return nil, ErrCiscoSetupUnavailable
	}

	system, err := u.systems.System(ctx)
	if err != nil || system == nil {
		return nil, ErrCiscoSetupUnavailable
	}

	setup, err := cisco.BuildSetup(
		account,
		system,
		publicBaseURL,
		u.secretKey,
		time.Now(),
	)
	if err != nil {
		return nil, err
	}

	return &CiscoSetupResponse{
		CertificateImportURI: setup.CertificateImportURI,
		CertificateImportURL: setup.CertificateImportURL,
		ConnectionCreateURI:  setup.ConnectionCreateURI,
		ConnectionCreateURL:  setup.ConnectionCreateURL,
		CertificatePassword:  setup.CertificatePassword,
		ConnectionName:       setup.ConnectionName,
		ServerAddress:        setup.ServerAddress,
		ServerPort:           setup.ServerPort,
		ExpiresAt:            setup.ExpiresAt,
	}, nil
}
