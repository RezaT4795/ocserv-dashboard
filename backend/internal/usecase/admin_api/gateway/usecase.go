package gateway

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mmtaee/ocserv-dashboard/backend/internal/authz"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/models"
	ocservuser "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/users"
)

const bytesInGiB int64 = 1 << 30

var gatewayUsername = regexp.MustCompile(`^[A-Za-z0-9._-]{2,64}$`)

type OwnerLookup interface {
	GetByUsername(context.Context, string) (*models.User, error)
}

type GroupLookup interface {
	ExistingNames(context.Context, []string) ([]string, error)
}

type UserProvisioner interface {
	Create(
		context.Context,
		*models.OcservUser,
	) (*models.OcservUser, error)

	UpdateSubscription(
		context.Context,
		authz.Principal,
		uint,
		ocservuser.SubscriptionUpdate,
	) (*models.OcservUser, error)

	DeleteUser(context.Context, authz.Principal, uint) error
}

type UserStatusLookup interface {
	FindUser(context.Context, string) (*models.OcservUser, error)
	CurrentMonthTotals(context.Context, uint, *time.Time) (int, int, error)
}

type SystemLookup interface {
	System(context.Context) (*models.System, error)
}

type Usecase struct {
	owners    OwnerLookup
	groups    GroupLookup
	users     UserProvisioner
	status    UserStatusLookup
	ownerName string
	systems   SystemLookup
	secretKey string
}

func New(
	owners OwnerLookup,
	groups GroupLookup,
	users UserProvisioner,
	status UserStatusLookup,
	ownerName string,
	systems SystemLookup,
	secretKey string,
) *Usecase {
	ownerName = strings.TrimSpace(ownerName)

	if ownerName == "" {
		ownerName = "gateway"
	}

	return &Usecase{
		owners:    owners,
		groups:    groups,
		users:     users,
		status:    status,
		ownerName: ownerName,
		systems:   systems,
		secretKey: secretKey,
	}
}

func (u *Usecase) CreateUser(
	ctx context.Context,
	data CreateUserData,
) (*CreateUserResponse, error) {
	username := strings.TrimSpace(data.Username)
	group := strings.TrimSpace(data.Group)

	if !gatewayUsername.MatchString(username) ||
		username == "." || username == ".." {
		return nil, errors.New("invalid username")
	}

	if strings.ContainsAny(data.Password, "\r\n\x00") {
		return nil, errors.New("invalid password")
	}

	if group == "" || group == "." || group == ".." || group == "*" ||
		strings.ContainsAny(group, "/\\:") ||
		strings.IndexFunc(group, unicode.IsControl) >= 0 {
		return nil, errors.New("invalid group")
	}

	if !data.TrafficType.IsValid() ||
		data.TrafficLimitGB < 0 ||
		data.TrafficLimitGB > 100000 {
		return nil, errors.New("invalid traffic configuration")
	}

	mode := models.ExpiryModeUnlimited
	var expireAt *time.Time

	if !data.Unlimited {
		if data.ExpireAt == nil ||
			strings.TrimSpace(*data.ExpireAt) == "" {
			return nil, errors.New(
				"expire_at is required unless unlimited is true",
			)
		}

		parsed, err := time.Parse(
			"2006-01-02",
			strings.TrimSpace(*data.ExpireAt),
		)

		if err != nil {
			return nil, errors.New(
				"expire_at must use YYYY-MM-DD format",
			)
		}

		mode = models.ExpiryModeFixed
		expireAt = &parsed
	}

	owner, err := u.owners.GetByUsername(ctx, u.ownerName)

	if err != nil || owner == nil ||
		owner.ID == 0 || owner.Superadmin {
		return nil, errors.New(
			"gateway owner must be an existing non-superadmin account",
		)
	}

	if group != "defaults" {
		names, err := u.groups.ExistingNames(
			ctx,
			[]string{group},
		)

		if err != nil {
			return nil, errors.New(
				"failed to verify gateway user group",
			)
		}

		if !slices.Contains(names, group) {
			return nil, errors.New("group not found")
		}
	}

	trafficLimitGB := data.TrafficLimitGB

	if data.TrafficType == models.Free {
		trafficLimitGB = 0
	}

	description := strings.TrimSpace(data.Description)

	if description == "" {
		description = "created via external gateway"
	}

	created, err := u.users.Create(ctx, &models.OcservUser{
		OwnerID:     owner.ID,
		Username:    username,
		Password:    data.Password,
		Group:       group,
		ExpiryMode:  mode,
		ExpireAt:    expireAt,
		TrafficType: data.TrafficType,
		TrafficSize: int64(trafficLimitGB) * bytesInGiB,
		Description: description,
	})

	if err != nil {
		// Lower-level command errors can contain credential material.
		return nil, errors.New("failed to create ocserv user")
	}

	var responseExpiry *string

	if created.ExpireAt != nil {
		value := created.ExpireAt.UTC().Format("2006-01-02")
		responseExpiry = &value
	}

	return &CreateUserResponse{
		RemoteUserID:   strconv.FormatUint(uint64(created.ID), 10),
		Username:       created.Username,
		Password:       created.Password,
		Group:          created.Group,
		Unlimited:      created.ExpiryMode == models.ExpiryModeUnlimited,
		ExpireAt:       responseExpiry,
		TrafficType:    created.TrafficType,
		TrafficLimitGB: int(created.TrafficSize / bytesInGiB),
	}, nil
}
