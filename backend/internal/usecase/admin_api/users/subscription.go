package ocservuser

import (
	"context"
	"errors"
	"time"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/authz"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	logger "github.com/mmtaee/ocserv-dashboard/backend/internal/platform/logging"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/repository"
)

var ErrFreeTrafficLimit = errors.New(
	"cannot set a traffic limit for a Free user",
)

// SubscriptionUpdate keeps renewal, usage reset and activation independent.
type SubscriptionUpdate struct {
	TrafficSize *int64
	Group       *string
	ExpireAt    *string
	Unlimited   bool
	ResetUsage  bool
	Activate    bool
}

func (u *Usecase) UpdateSubscription(
	ctx context.Context,
	principal authz.Principal,
	id uint,
	input SubscriptionUpdate,
) (*models.OcservUser, error) {
	var previous, updated models.OcservUser
	var groupAttempted, unlockAttempted bool

	err := u.Repository.WithTransaction(
		ctx,
		func(tx repository.OcservUserBulkTx) error {
			accounts, err := tx.GetByIDsForUpdate(ctx, []uint{id})
			if err != nil {
				return err
			}
			if len(accounts) != 1 {
				return ErrUserNotFound
			}

			previous = accounts[0]

			if err := principal.RequireOwner(previous.OwnerID); err != nil {
				return err
			}

			updated = previous

			if input.TrafficSize != nil {
				if updated.TrafficType == models.Free {
					return ErrFreeTrafficLimit
				}
				updated.TrafficSize = *input.TrafficSize
			}

			if input.Group != nil {
				updated.Group = *input.Group
			}

			if err := applyExpiryUpdate(
				&updated,
				UpdateOcservUserData{
					ExpireAt:  input.ExpireAt,
					Unlimited: input.Unlimited,
				},
			); err != nil {
				return err
			}

			if input.ResetUsage {
				now := time.Now().UTC()

				updated.RunningRx = 0
				updated.RunningTx = 0
				updated.UsageResetAt = &now
			}

			if input.Activate {
				updated.IsLocked = false
				updated.DeactivatedAt = nil
			}

			// The row remains locked until persistence
			// and access changes complete.
			if _, err := tx.Update(ctx, &updated); err != nil {
				return err
			}

			if input.Group != nil && updated.Group != previous.Group {
				groupAttempted = true

				if err := u.accounts.Create(
					updated.Group,
					updated.Username,
					updated.Password,
					updated.Config,
				); err != nil {
					return err
				}
			}

			if input.Activate {
				unlockAttempted = true

				if _, err := u.accounts.UnLock(
					updated.Username,
				); err != nil {
					return err
				}
			}

			return nil
		},
	)

	if err != nil {
		// Restore external state if a mutation failed
		// or the database rolled back.
		if groupAttempted {
			if restoreErr := u.accounts.Create(
				previous.Group,
				previous.Username,
				previous.Password,
				previous.Config,
			); restoreErr != nil {
				logger.Error(
					"failed to restore subscription group for user %d",
					previous.ID,
				)
			}
		}

		if (groupAttempted || unlockAttempted) &&
			(previous.IsLocked || previous.DeactivatedAt != nil) {
			if _, restoreErr := u.accounts.Lock(
				previous.Username,
			); restoreErr != nil {
				logger.Error(
					"failed to restore subscription access for user %d",
					previous.ID,
				)
			}
		}

		if groupAttempted {
			u.reload()
		}

		return nil, err
	}

	if groupAttempted {
		u.reload()
	}

	return &updated, nil
}
