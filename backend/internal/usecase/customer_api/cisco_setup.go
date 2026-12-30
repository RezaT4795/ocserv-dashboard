package customer

import (
	"context"
	"errors"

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
		ConnectionCreateURI:  setup.ConnectionCreateURI,
		CertificatePassword:  setup.CertificatePassword,
		ConnectionName:       setup.ConnectionName,
		ServerAddress:        setup.ServerAddress,
		ServerPort:           setup.ServerPort,
	}, nil
}

func (u *Usecase) CiscoCertificatePathByToken(
	ctx context.Context,
	token string,
) (string, string, error) {
	now := u.now()

	claims, err := cisco.ParseCertificateToken(
		token,
		now,
		u.secretKey,
	)
	if err != nil {
		return "", "", err
	}

	account, err := u.user(ctx, claims.Username)

	if err != nil ||
		!cisco.AccountAvailable(account, now) ||
		account.ID != claims.UserID {
		return "", "", cisco.ErrInvalidToken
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
