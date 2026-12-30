package gateway

import (
	"context"
	"errors"
	"strconv"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/authz"
	ocservuser "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/users"
	"gorm.io/gorm"
)

var ErrDeleteUnavailable = errors.New(
	"failed to delete gateway user",
)

func (u *Usecase) DeleteUser(
	ctx context.Context,
	username string,
) (*DeleteUserResponse, error) {
	principal, account, err := u.ownedUser(
		ctx,
		username,
	)

	if err != nil {
		return nil, err
	}

	err = u.users.DeleteUser(
		ctx,
		principal,
		account.ID,
	)

	switch {
	case errors.Is(err, authz.ErrForbidden),
		errors.Is(err, gorm.ErrRecordNotFound),
		errors.Is(err, ocservuser.ErrUserNotFound):

		return nil, ErrUserNotFound

	case err != nil:
		return nil, ErrDeleteUnavailable
	}

	return &DeleteUserResponse{
		RemoteUserID: strconv.FormatUint(
			uint64(account.ID),
			10,
		),
		Username: account.Username,
		Deleted:  true,
	}, nil
}
