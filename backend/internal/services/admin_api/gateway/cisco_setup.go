package gateway

import (
	"errors"
	"net/http"

	"github.com/labstack/echo/v5"
	ciscoservice "github.com/mmtaee/ocserv-dashboard/backend/internal/services/cisco"
	gatewayusecase "github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/admin_api/gateway"
	"github.com/mmtaee/ocserv-dashboard/backend/pkg/request"
)

// @Summary Gateway Cisco Secure Client setup
// @Description Returns signed Cisco setup links for an active gateway-owned user.
// @Tags Gateway
// @Produce json
// @Param Authorization header string true "Bearer GATEWAY_API_TOKEN"
// @Param username path string true "Ocserv username"
// @Success 200 {object} gatewayusecase.CiscoSetupResponse
// @Failure 400 {object} request.ErrorResponse
// @Failure 401 {object} middlewares.Unauthorized
// @Failure 404 {object} request.ErrorResponse
// @Failure 500 {object} request.ErrorResponse
// @Router /gateway/users/{username}/cisco-setup [post]
func (ctl *Controller) CiscoSetup(c *echo.Context) error {
	c.Response().Header().Set(
		echo.HeaderCacheControl,
		"no-store",
	)

	res, err := ctl.usecase.CiscoSetup(
		c.Request().Context(),
		c.Param("username"),
		ciscoservice.PublicAPIBaseURL(c.Request()),
	)

	switch {
	case errors.Is(err, gatewayusecase.ErrUserNotFound):
		return c.JSON(
			http.StatusNotFound,
			request.ErrorResponse{
				Error:   []string{"user not found"},
				Message: []string{},
			},
		)

	case errors.Is(err, gatewayusecase.ErrStatusUnavailable),
		errors.Is(err, gatewayusecase.ErrCiscoSetupUnavailable):
		return c.JSON(
			http.StatusInternalServerError,
			request.ErrorResponse{
				Error: []string{
					"gateway Cisco setup is unavailable",
				},
				Message: []string{},
			},
		)

	case err != nil:
		return ctl.request.BadRequest(c, err)

	default:
		return c.JSON(http.StatusOK, res)
	}
}
