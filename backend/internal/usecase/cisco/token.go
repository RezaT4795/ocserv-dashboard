package cisco

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var ErrInvalidToken = errors.New("invalid Cisco setup token")

type CertificateClaims struct {
	UserID   uint   `json:"uid"`
	Username string `json:"sub"`
	Expires  int64  `json:"exp"`
}

func CreateCertificateToken(
	userID uint,
	username string,
	expiresAt time.Time,
	secretKey string,
) (string, error) {
	if userID == 0 ||
		strings.TrimSpace(username) == "" ||
		strings.TrimSpace(secretKey) == "" {
		return "", ErrInvalidToken
	}

	raw, err := json.Marshal(CertificateClaims{
		UserID:   userID,
		Username: username,
		Expires:  expiresAt.Unix(),
	})
	if err != nil {
		return "", err
	}

	payload := base64.RawURLEncoding.EncodeToString(raw)

	return payload + "." +
		signCertificatePayload(payload, secretKey), nil
}

func ParseCertificateToken(
	token string,
	now time.Time,
	secretKey string,
) (CertificateClaims, error) {
	var claims CertificateClaims

	parts := strings.Split(token, ".")

	if len(parts) != 2 ||
		strings.TrimSpace(secretKey) == "" ||
		!hmac.Equal(
			[]byte(signCertificatePayload(parts[0], secretKey)),
			[]byte(parts[1]),
		) {
		return claims, ErrInvalidToken
	}

	raw, err := base64.RawURLEncoding.DecodeString(parts[0])

	if err != nil ||
		json.Unmarshal(raw, &claims) != nil ||
		claims.UserID == 0 ||
		strings.TrimSpace(claims.Username) == "" ||
		!now.Before(time.Unix(claims.Expires, 0)) {
		return CertificateClaims{}, ErrInvalidToken
	}

	return claims, nil
}

func signCertificatePayload(payload, secretKey string) string {
	mac := hmac.New(sha256.New, []byte(secretKey))

	// Domain separation prevents reuse as a customer access token.
	_, _ = mac.Write([]byte("cisco-setup-v1." + payload))

	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
