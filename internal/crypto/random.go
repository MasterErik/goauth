package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// RandomBytes возвращает n криптографически случайных байт.
func RandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, fmt.Errorf("crypto: random bytes: length must be positive")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("crypto: random bytes: %w", err)
	}
	return b, nil
}

// RandomToken возвращает непрозрачный случайный токен:
// nBytes случайности в base64url без padding (URL/cookie-safe).
func RandomToken(nBytes int) (string, error) {
	b, err := RandomBytes(nBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
