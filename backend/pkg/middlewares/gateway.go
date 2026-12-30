package middlewares

import (
	"crypto/subtle"
	"strings"

	"github.com/labstack/echo/v5"
)

// GatewayTokenMiddleware authenticates only external gateway requests.
// Usage: e.Group("/gateway", middlewares.GatewayTokenMiddleware(token))
func GatewayTokenMiddleware(token string) echo.MiddlewareFunc {
	expected := strings.TrimSpace(token)

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			actual, err := BearerToken(c)

			if expected == "" || err != nil ||
				subtle.ConstantTimeCompare(
					[]byte(actual),
					[]byte(expected),
				) != 1 {
				return UnauthorizedError(
					c,
					"invalid gateway API token",
				)
			}

			return next(c)
		}
	}
}
