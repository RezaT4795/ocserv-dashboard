package gateway

import (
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
