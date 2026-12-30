package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/authz"
	ocservuser "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/users"
	"gorm.io/gorm"
)

var (
	ErrInvalidSubscription = errors.New(
		"invalid subscription",
	)

	ErrSubscriptionUnavailable = errors.New(
		"failed to update gateway user subscription",
	)
)

func (u *Usecase) UpdateUserSubscription(
	ctx context.Context,
	username string,
	data UpdateUserSubscriptionData,
) (*UserStatusResponse, error) {
	update := ocservuser.SubscriptionUpdate{
		Unlimited:  data.Unlimited,
		ResetUsage: data.ResetTrafficUsage,
		Activate:   data.Activate,
	}

	invalid := func(message string) error {
		return fmt.Errorf(
			"%w: %s",
			ErrInvalidSubscription,
			message,
		)
	}

	switch {
	case data.TrafficLimitGB != nil &&
		data.TrafficLimitBytes != nil:

		return nil, invalid(
			"traffic_limit_gb and traffic_limit_bytes cannot be used together",
		)

	case data.TrafficLimitGB != nil:

		if *data.TrafficLimitGB < 1 ||
			*data.TrafficLimitGB > 100000 {
			return nil, invalid(
				"traffic_limit_gb is out of range",
			)
		}

		size := int64(*data.TrafficLimitGB) * bytesInGiB
		update.TrafficSize = &size

	case data.TrafficLimitBytes != nil:

		if *data.TrafficLimitBytes < 1 ||
			*data.TrafficLimitBytes > 100000*bytesInGiB {
			return nil, invalid(
				"traffic_limit_bytes is out of range",
			)
		}

		update.TrafficSize = data.TrafficLimitBytes
	}

	// Preserve the original gateway contract:
	// unlimited takes precedence.
	if !data.Unlimited && data.ExpireAt != nil {
		date := strings.TrimSpace(*data.ExpireAt)

		if _, err := time.Parse(
			"2006-01-02",
			date,
		); err != nil {
			return nil, invalid(
				"expire_at must use YYYY-MM-DD format",
			)
		}

		update.ExpireAt = &date
	}

	if data.Group != nil {
		group := strings.TrimSpace(*data.Group)

		if group == "" ||
			group == "." ||
			group == ".." ||
			group == "*" ||
			len(group) > 16 ||
			strings.ContainsAny(group, "/\\:") ||
			strings.IndexFunc(group, unicode.IsControl) >= 0 {

			return nil, invalid("invalid group")
		}

		update.Group = &group
	}

	if update.TrafficSize == nil &&
		update.ExpireAt == nil &&
		!update.Unlimited &&
		!update.ResetUsage &&
		!update.Activate &&
		update.Group == nil {

		return nil, invalid(
			"at least one subscription field is required",
		)
	}

	principal, account, err := u.ownedUser(ctx, username)
	if err != nil {
		return nil, err
	}

	if update.Group != nil && *update.Group != "defaults" {
		names, err := u.groups.ExistingNames(
			ctx,
			[]string{*update.Group},
		)

		if err != nil {
			return nil, ErrSubscriptionUnavailable
		}

		if !slices.Contains(names, *update.Group) {
			return nil, invalid("group not found")
		}
	}

	updated, err := u.users.UpdateSubscription(
		ctx,
		principal,
		account.ID,
		update,
	)

	switch {
	case errors.Is(err, authz.ErrForbidden),
		errors.Is(err, gorm.ErrRecordNotFound),
		errors.Is(err, ocservuser.ErrUserNotFound):

		return nil, ErrUserNotFound

	case errors.Is(err, ocservuser.ErrFreeTrafficLimit):

		return nil, invalid(err.Error())

	case err != nil || updated == nil:

		return nil, ErrSubscriptionUnavailable
	}

	return u.buildUserStatus(ctx, updated)
}
