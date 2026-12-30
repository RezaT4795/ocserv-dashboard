package customer

import (
	"context"
	"errors"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	ocservuser "github.com/mmtaee/ocserv-dashboard/backend/internal/ocserv/user"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/cisco"
)

func (u *Usecase) CiscoSetup(
	ctx context.Context,
	username string,
	publicBaseURL string,
) (*CiscoSetup, error) {
	account, err := u.user(ctx, username)
	if err != nil {
		return nil, err
	}

	system, err := u.systems.System(ctx)
	if err != nil {
		return nil, err
	}

	setup, err := cisco.BuildSetup(
		account,
		system,
		publicBaseURL,
		u.secretKey,
		u.now(),
	)
	if err != nil {
		return nil, err
	}

	return &CiscoSetup{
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

func (u *Usecase) CiscoCertificatePathByToken(
	ctx context.Context,
	token string,
) (string, string, error) {
	account, err := u.ciscoAccountByToken(ctx, token)
	if err != nil {
		return "", "", err
	}

	if u.certificates == nil {
		return "", "", ErrCertificateStoreUnavailable
	}

	// A public download may read an existing active certificate,
	// but must never recreate a missing or revoked credential.
	if !account.CertificateEnabled {
		return "", "", errors.New(
			"active certificate is unavailable",
		)
	}

	path, err := u.certificates.CertificatePath(account.Username)
	if err != nil {
		return "", "", errors.New(
			"active certificate is unavailable",
		)
	}

	return path, account.Username, nil
}

func (u *Usecase) ciscoAccountByToken(
	ctx context.Context,
	token string,
) (*models.OcservUser, error) {
	now := u.now()

	claims, err := cisco.ParseCertificateToken(
		token,
		now,
		u.secretKey,
	)
	if err != nil {
		return nil, err
	}

	account, err := u.user(ctx, claims.Username)
	if err != nil ||
		!cisco.AccountAvailable(account, now) ||
		account.ID != claims.UserID {
		return nil, cisco.ErrInvalidToken
	}

	return account, nil
}

func (u *Usecase) CiscoCertificateImportURI(
	ctx context.Context,
	token string,
	publicBaseURL string,
) (string, error) {
	if _, err := u.ciscoAccountByToken(ctx, token); err != nil {
		return "", err
	}

	return cisco.BuildCertificateImportURI(
		publicBaseURL,
		token,
	)
}

func (u *Usecase) CiscoConnectionCreateURI(
	ctx context.Context,
	token string,
) (string, error) {
	account, err := u.ciscoAccountByToken(ctx, token)
	if err != nil {
		return "", err
	}

	system, err := u.systems.System(ctx)
	if err != nil || system == nil {
		return "", errors.New(
			"failed to load client profile settings",
		)
	}

	return ocservuser.BuildAnyConnectCreateURI(
		system.ClientProfileConnectionName,
		system.ClientProfileServerAddress,
		system.ClientProfileServerPort,
		account.Username,
	)
}
