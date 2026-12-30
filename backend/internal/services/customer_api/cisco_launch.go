package customerapi

import (
	"errors"
	"net/http"

	"github.com/labstack/echo/v5"
	ciscoservice "github.com/mmtaee/ocserv-dashboard/backend/internal/services/cisco"
	"github.com/mmtaee/ocserv-dashboard/backend/internal/usecase/cisco"
	"github.com/mmtaee/ocserv-dashboard/backend/pkg/middlewares"
)

// @Summary Launch Cisco certificate import
// @Tags Customers
// @Produce text/html
// @Param token path string true "Short-lived Cisco setup token"
// @Success 302
// @Failure 400 {object} request.ErrorResponse
// @Failure 401 {object} middlewares.Unauthorized
// @Failure 429 {object} middlewares.TooManyRequests
// @Router /customers/setup/cisco/launch/certificate/{token} [get]
func (ctl *CustomerController) LaunchCiscoCertificateImport(
	c *echo.Context,
) error {
	uri, err := ctl.usecase.CiscoCertificateImportURI(
		c.Request().Context(),
		c.Param("token"),
		ciscoservice.PublicAPIBaseURL(c.Request()),
	)

	return ctl.ciscoLaunchResponse(c, uri, err)
}

// @Summary Launch Cisco connection creation
// @Tags Customers
// @Produce text/html
// @Param token path string true "Short-lived Cisco setup token"
// @Success 302
// @Failure 400 {object} request.ErrorResponse
// @Failure 401 {object} middlewares.Unauthorized
// @Failure 429 {object} middlewares.TooManyRequests
// @Router /customers/setup/cisco/launch/connection/{token} [get]
func (ctl *CustomerController) LaunchCiscoConnectionCreate(
	c *echo.Context,
) error {
	uri, err := ctl.usecase.CiscoConnectionCreateURI(
		c.Request().Context(),
		c.Param("token"),
	)

	return ctl.ciscoLaunchResponse(c, uri, err)
}

func (ctl *CustomerController) ciscoLaunchResponse(
	c *echo.Context,
	uri string,
	err error,
) error {
	c.Response().Header().Set(
		echo.HeaderCacheControl,
		"no-store",
	)
	c.Response().Header().Set("Pragma", "no-cache")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	c.Response().Header().Set("X-Content-Type-Options", "nosniff")

	if errors.Is(err, cisco.ErrInvalidToken) {
		return middlewares.UnauthorizedError(
			c,
			"invalid Cisco setup token",
		)
	}

	if err != nil {
		return ctl.request.BadRequest(c, err)
	}

	return c.Redirect(http.StatusFound, uri)
}
