package broker

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Telegram Login Widget (https://core.telegram.org/widgets/login):
// data-check-string — все поля кроме hash, отсортированные по ключу,
// строки "key=value", соединённые "\n"; подпись — HMAC-SHA256 с ключом
// SHA256(bot_token). Свежесть: auth_date не старше MaxTelegramAuthAge.
// Без bot_token модуль выключен.

// MaxTelegramAuthAge — максимальное старение auth_date (300с по заданию).
const MaxTelegramAuthAge = 300 * time.Second

// TelegramAuth — проверенные данные Telegram Login Widget.
type TelegramAuth struct {
	ID        int64
	FirstName string
	LastName  string
	Username  string
	PhotoURL  string
	AuthDate  int64 // unix seconds
	Hash      string
}

// telegramDataCheckString собирает каноническую строку проверки:
// все ключи кроме "hash", сортировка по ключу, пары key=value через \n.
func telegramDataCheckString(data map[string]string) string {
	keys := make([]string, 0, len(data))
	for k := range data {
		if k == "hash" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"="+data[k])
	}
	return strings.Join(lines, "\n")
}

// VerifyTelegramSignature проверяет HMAC подпись data против botToken
// constant-time сравнением. hash ожидается hex (64 символа).
func VerifyTelegramSignature(data map[string]string, botToken, hash string) bool {
	if botToken == "" || hash == "" {
		return false
	}
	secret := sha256.Sum256([]byte(botToken))
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte(telegramDataCheckString(data)))
	expected := mac.Sum(nil)
	got, err := hex.DecodeString(strings.ToLower(hash))
	if err != nil || len(got) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare(expected, got) == 1
}

// VerifyTelegramLogin проверяет подпись и свежесть auth_date <= 300с
// относительно now, затем разбирает обязательные поля. Ошибки обёрнуты
// в ErrInvalidTelegramAuth (или ErrTelegramDisabled без токена); наружу
// broker отдаёт generic-текст, причина — только в лог.
func VerifyTelegramLogin(data map[string]string, botToken string, now time.Time) (TelegramAuth, error) {
	if botToken == "" {
		return TelegramAuth{}, fmt.Errorf("%w", ErrTelegramDisabled)
	}
	hash := data["hash"]
	if hash == "" {
		return TelegramAuth{}, fmt.Errorf("%w: missing hash", ErrInvalidTelegramAuth)
	}
	if !VerifyTelegramSignature(data, botToken, hash) {
		return TelegramAuth{}, fmt.Errorf("%w: bad signature", ErrInvalidTelegramAuth)
	}
	authDateRaw, ok := data["auth_date"]
	if !ok || authDateRaw == "" {
		return TelegramAuth{}, fmt.Errorf("%w: missing auth_date", ErrInvalidTelegramAuth)
	}
	authDate, err := strconv.ParseInt(authDateRaw, 10, 64)
	if err != nil {
		return TelegramAuth{}, fmt.Errorf("%w: bad auth_date", ErrInvalidTelegramAuth)
	}
	// Свежесть: auth_date не в будущем и не старше 300с на момент now.
	age := now.Unix() - authDate
	if age < 0 {
		return TelegramAuth{}, fmt.Errorf("%w: auth_date in the future", ErrInvalidTelegramAuth)
	}
	if age > int64(MaxTelegramAuthAge/time.Second) {
		return TelegramAuth{}, fmt.Errorf("%w: auth_date expired", ErrInvalidTelegramAuth)
	}
	idRaw, ok := data["id"]
	if !ok || idRaw == "" {
		return TelegramAuth{}, fmt.Errorf("%w: missing id", ErrInvalidTelegramAuth)
	}
	id, err := strconv.ParseInt(idRaw, 10, 64)
	if err != nil || id <= 0 {
		return TelegramAuth{}, fmt.Errorf("%w: bad id", ErrInvalidTelegramAuth)
	}
	return TelegramAuth{
		ID:        id,
		FirstName: data["first_name"],
		LastName:  data["last_name"],
		Username:  data["username"],
		PhotoURL:  data["photo_url"],
		AuthDate:  authDate,
		Hash:      hash,
	}, nil
}
