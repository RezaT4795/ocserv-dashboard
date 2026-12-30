package request

import (
	"mime"
	"net/http"
	"os"

	"github.com/labstack/echo/v5"
)

// CertificateAttachment serves a certificate selected by an authorized usecase.
// Echo's default filesystem is restricted to the server's working directory.
func CertificateAttachment(
	c *echo.Context,
	path string,
	username string,
) error {
	file, err := os.Open(path)
	if err != nil {
		return echo.ErrNotFound
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return echo.ErrNotFound
	}

	filename := username + ".p12"

	headers := c.Response().Header()

	headers.Set(
		echo.HeaderContentType,
		"application/x-pkcs12",
	)
	headers.Set(
		echo.HeaderContentDisposition,
		mime.FormatMediaType(
			"attachment",
			map[string]string{"filename": filename},
		),
	)
	headers.Set(echo.HeaderCacheControl, "no-store")
	headers.Set("Pragma", "no-cache")
	headers.Set("X-Content-Type-Options", "nosniff")

	http.ServeContent(
		c.Response(),
		c.Request(),
		filename,
		info.ModTime(),
		file,
	)

	return nil
}
