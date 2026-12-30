package gateway

import (
	"errors"
	"net/http"

	"github.com/labstack/echo/v5"
	gatewayusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/gateway"
	"github.com/mmtaee/ocserv-dashboard/backend/pkg/request"
)

type Controller struct {
	request request.CustomRequestInterface
	usecase *gatewayusecase.Usecase
}

func New(usecase *gatewayusecase.Usecase) *Controller {
	return &Controller{
		request: request.NewCustomRequest(),
		usecase: usecase,
	}
}

// CreateUser creates an Ocserv user on the local node.
// @Summary Gateway ocserv user creation
// @Description Creates a local ocserv user for an authenticated external gateway.
// @Tags Gateway
// @Accept json
// @Produce json
// @Param Authorization header string true "Bearer GATEWAY_API_TOKEN"
// @Param request body gatewayusecase.CreateUserData true "gateway user create data"
// @Success 201 {object} gatewayusecase.CreateUserResponse
// @Failure 400 {object} request.ErrorResponse
// @Failure 401 {object} middlewares.Unauthorized
// @Router /gateway/users [post]
func (ctl *Controller) CreateUser(c *echo.Context) error {
	var input gatewayusecase.CreateUserData

	if err := ctl.request.DoValidate(c, &input); err != nil {
		return ctl.request.BadRequest(c, err)
	}

	result, err := ctl.usecase.CreateUser(
		c.Request().Context(),
		input,
	)

	if err != nil {
		return ctl.request.BadRequest(c, err)
	}

	return c.JSON(http.StatusCreated, result)
}

// UserStatus returns the persisted access state and quota usage of a gateway user.
// @Summary Gateway ocserv user status
// @Description Returns access state, expiry, traffic limit, consumed traffic, and remaining traffic for a gateway-owned user.
// @Tags Gateway
// @Produce json
// @Param Authorization header string true "Bearer GATEWAY_API_TOKEN"
// @Param username path string true "Ocserv username"
// @Success 200 {object} gatewayusecase.UserStatusResponse
// @Failure 400 {object} request.ErrorResponse
// @Failure 401 {object} middlewares.Unauthorized
// @Failure 404 {object} request.ErrorResponse
// @Failure 500 {object} request.ErrorResponse
// @Router /gateway/users/{username}/status [get]
func (ctl *Controller) UserStatus(c *echo.Context) error {
	result, err := ctl.usecase.UserStatus(
		c.Request().Context(),
		c.Param("username"),
	)

	switch {
	case errors.Is(err, gatewayusecase.ErrInvalidUsername):
		return ctl.request.BadRequest(c, err)

	case errors.Is(err, gatewayusecase.ErrUserNotFound):
		return c.JSON(http.StatusNotFound, request.ErrorResponse{
			Error:   []string{"user not found"},
			Message: []string{},
		})

	case err != nil:
		return c.JSON(
			http.StatusInternalServerError,
			request.ErrorResponse{
				Error:   []string{"failed to retrieve gateway user status"},
				Message: []string{},
			},
		)

	default:
		return c.JSON(http.StatusOK, result)
	}
}

// UpdateUserSubscription updates independent fields of a gateway-owned subscription.
// @Summary Gateway ocserv user subscription update
// @Description Updates traffic limit, expiry, usage reset, activation state, and group for a gateway-owned user.
// @Tags Gateway
// @Accept json
// @Produce json
// @Param Authorization header string true "Bearer GATEWAY_API_TOKEN"
// @Param username path string true "Ocserv username"
// @Param request body gatewayusecase.UpdateUserSubscriptionData true "gateway user subscription update data"
// @Success 200 {object} gatewayusecase.UserStatusResponse
// @Failure 400 {object} request.ErrorResponse
// @Failure 401 {object} middlewares.Unauthorized
// @Failure 404 {object} request.ErrorResponse
// @Failure 500 {object} request.ErrorResponse
// @Router /gateway/users/{username}/subscription [patch]
func (ctl *Controller) UpdateUserSubscription(
	c *echo.Context,
) error {
	var input gatewayusecase.UpdateUserSubscriptionData

	if err := ctl.request.DoValidate(c, &input); err != nil {
		return ctl.request.BadRequest(c, err)
	}

	result, err := ctl.usecase.UpdateUserSubscription(
		c.Request().Context(),
		c.Param("username"),
		input,
	)

	switch {
	case errors.Is(err, gatewayusecase.ErrInvalidUsername),
		errors.Is(err, gatewayusecase.ErrInvalidSubscription):

		return ctl.request.BadRequest(c, err)

	case errors.Is(err, gatewayusecase.ErrUserNotFound):

		return c.JSON(
			http.StatusNotFound,
			request.ErrorResponse{
				Error:   []string{"user not found"},
				Message: []string{},
			},
		)

	case err != nil:

		return c.JSON(
			http.StatusInternalServerError,
			request.ErrorResponse{
				Error:   []string{err.Error()},
				Message: []string{},
			},
		)

	default:
		return c.JSON(http.StatusOK, result)
	}
}

// DeleteUser removes an existing gateway-owned ocserv user.
// @Summary Gateway ocserv user deletion
// @Description Deletes an existing gateway-owned ocserv user.
// @Tags Gateway
// @Produce json
// @Param Authorization header string true "Bearer GATEWAY_API_TOKEN"
// @Param username path string true "Ocserv username"
// @Success 200 {object} gatewayusecase.DeleteUserResponse
// @Failure 400 {object} request.ErrorResponse
// @Failure 401 {object} middlewares.Unauthorized
// @Failure 404 {object} request.ErrorResponse
// @Failure 500 {object} request.ErrorResponse
// @Router /gateway/users/{username} [delete]
func (ctl *Controller) DeleteUser(c *echo.Context) error {
	result, err := ctl.usecase.DeleteUser(
		c.Request().Context(),
		c.Param("username"),
	)

	switch {
	case errors.Is(err, gatewayusecase.ErrInvalidUsername):
		return ctl.request.BadRequest(c, err)

	case errors.Is(err, gatewayusecase.ErrUserNotFound):
		return c.JSON(
			http.StatusNotFound,
			request.ErrorResponse{
				Error:   []string{"user not found"},
				Message: []string{},
			},
		)

	case err != nil:
		return c.JSON(
			http.StatusInternalServerError,
			request.ErrorResponse{
				Error:   []string{"failed to delete gateway user"},
				Message: []string{},
			},
		)

	default:
		return c.JSON(http.StatusOK, result)
	}
}
