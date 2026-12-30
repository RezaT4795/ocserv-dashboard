package gateway

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/authz"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	"gorm.io/gorm"
)

var (
	ErrInvalidUsername   = errors.New("invalid username")
	ErrUserNotFound      = errors.New("user not found")
	ErrStatusUnavailable = errors.New("failed to retrieve gateway user status")
)

func (u *Usecase) UserStatus(
	ctx context.Context,
	username string,
) (*UserStatusResponse, error) {
	_, account, err := u.ownedUser(ctx, username)
	if err != nil {
		return nil, err
	}

	return u.buildUserStatus(ctx, account)
}

func (u *Usecase) ownedUser(
	ctx context.Context,
	username string,
) (authz.Principal, *models.OcservUser, error) {
	username = strings.TrimSpace(username)

	if !gatewayUsername.MatchString(username) ||
		username == "." || username == ".." {
		return authz.Principal{}, nil, ErrInvalidUsername
	}

	owner, err := u.owners.GetByUsername(ctx, u.ownerName)

	if err != nil || owner == nil ||
		owner.ID == 0 || owner.Superadmin {
		return authz.Principal{}, nil, ErrStatusUnavailable
	}

	account, err := u.status.FindUser(ctx, username)

	if errors.Is(err, gorm.ErrRecordNotFound) {
		return authz.Principal{}, nil, ErrUserNotFound
	}

	if err != nil || account == nil {
		return authz.Principal{}, nil, ErrStatusUnavailable
	}

	if account.OwnerID != owner.ID {
		return authz.Principal{}, nil, ErrUserNotFound
	}

	return authz.Principal{
		UserID:   owner.ID,
		Username: owner.Username,
	}, account, nil
}

func (u *Usecase) buildUserStatus(
	ctx context.Context,
	account *models.OcservUser,
) (*UserStatusResponse, error) {

	rxBytes := int64(account.RunningRx)
	txBytes := int64(account.RunningTx)

	switch account.TrafficType {
	case models.MonthlyTransmit,
		models.MonthlyReceive,
		models.MonthlyRxTx:

		rx, tx, err := u.status.CurrentMonthTotals(
			ctx,
			account.ID,
			account.UsageResetAt,
		)

		if err != nil {
			return nil, ErrStatusUnavailable
		}

		rxBytes, txBytes = int64(rx), int64(tx)
	}

	var consumedBytes int64

	switch account.TrafficType {
	case models.MonthlyTransmit, models.TotallyTransmit:
		consumedBytes = txBytes

	case models.MonthlyReceive, models.TotallyReceive:
		consumedBytes = rxBytes

	default:
		consumedBytes = rxBytes + txBytes
	}

	remainingBytes := max(
		int64(0),
		account.TrafficSize-consumedBytes,
	)

	return &UserStatusResponse{
		RemoteUserID:          strconv.FormatUint(uint64(account.ID), 10),
		Username:              account.Username,
		Group:                 account.Group,
		Active:                account.DeactivatedAt == nil && !account.IsLocked,
		Locked:                account.IsLocked,
		Deactivated:           account.DeactivatedAt != nil,
		Unlimited:             account.ExpiryMode == models.ExpiryModeUnlimited,
		ExpireAt:              statusDate(account.ExpireAt),
		DeactivatedAt:         statusDate(account.DeactivatedAt),
		TrafficType:           account.TrafficType,
		TrafficLimitGB:        float64(account.TrafficSize) / float64(bytesInGiB),
		TrafficConsumedGB:     float64(consumedBytes) / float64(bytesInGiB),
		TrafficRemainingGB:    float64(remainingBytes) / float64(bytesInGiB),
		RxGB:                  float64(rxBytes) / float64(bytesInGiB),
		TxGB:                  float64(txBytes) / float64(bytesInGiB),
		TrafficLimitBytes:     account.TrafficSize,
		TrafficConsumedBytes:  consumedBytes,
		TrafficRemainingBytes: remainingBytes,
		RxBytes:               rxBytes,
		TxBytes:               txBytes,
	}, nil
}

func statusDate(value *time.Time) *string {
	if value == nil {
		return nil
	}

	formatted := value.UTC().Format("2006-01-02")
	return &formatted
}
