package broker

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testBotToken — test-only фиктивный токен бота, не секрет.
const testBotToken = "123456:TEST-ONLY-token-for-telegram-tests"

var testTelegramNow = time.Unix(1_700_000_900, 0).UTC()

// signData — независимый (в тестах) расчёт подписи по спецификации Telegram.
func signData(t *testing.T, data map[string]string, botToken string) string {
	t.Helper()
	keys := make([]string, 0, len(data))
	for k := range data {
		if k != "hash" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var lines []string
	for _, k := range keys {
		lines = append(lines, k+"="+data[k])
	}
	secret := sha256.Sum256([]byte(botToken))
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(mac.Sum(nil))
}

func validTelegramData(authDate int64) map[string]string {
	return map[string]string{
		"id":         "424242",
		"first_name": "Ivan",
		"last_name":  "Petrov",
		"username":   "ivan_p",
		"photo_url":  "https://example.invalid/photo.jpg",
		"auth_date":  strconv.FormatInt(authDate, 10),
	}
}

func signedTelegramData(t *testing.T, data map[string]string) map[string]string {
	t.Helper()
	out := make(map[string]string, len(data)+1)
	for k, v := range data {
		out[k] = v
	}
	out["hash"] = signData(t, data, testBotToken)
	return out
}

func TestTelegramValidLogin(t *testing.T) {
	data := signedTelegramData(t, validTelegramData(testTelegramNow.Unix()-60))
	auth, err := VerifyTelegramLogin(data, testBotToken, testTelegramNow)
	if err != nil {
		t.Fatalf("VerifyTelegramLogin: %v", err)
	}
	if auth.ID != 424242 || auth.Username != "ivan_p" || auth.FirstName != "Ivan" {
		t.Fatalf("auth = %+v", auth)
	}
	if !VerifyTelegramSignature(data, testBotToken, data["hash"]) {
		t.Fatal("signature must verify")
	}
}

func TestTelegramBoundary300s(t *testing.T) {
	// Ровно 300с — допустимо; 301с — отказ.
	atBoundary := signedTelegramData(t, validTelegramData(testTelegramNow.Unix()-300))
	if _, err := VerifyTelegramLogin(atBoundary, testBotToken, testTelegramNow); err != nil {
		t.Fatalf("300s must pass: %v", err)
	}
	expired := signedTelegramData(t, validTelegramData(testTelegramNow.Unix()-301))
	if _, err := VerifyTelegramLogin(expired, testBotToken, testTelegramNow); !errors.Is(err, ErrInvalidTelegramAuth) {
		t.Fatalf("301s: err=%v, want ErrInvalidTelegramAuth", err)
	}
}

func TestTelegramInvalidCases(t *testing.T) {
	now := testTelegramNow
	good := signedTelegramData(t, validTelegramData(now.Unix()-10))

	tampered := make(map[string]string, len(good))
	for k, v := range good {
		tampered[k] = v
	}
	tampered["first_name"] = "Mallory"

	missingHash := make(map[string]string, len(good))
	for k, v := range good {
		if k != "hash" {
			missingHash[k] = v
		}
	}

	badAuthDate := signedTelegramData(t, func() map[string]string {
		d := validTelegramData(now.Unix() - 10)
		d["auth_date"] = "not-a-number"
		return d
	}())
	missingAuthDate := validTelegramData(now.Unix() - 10)
	delete(missingAuthDate, "auth_date")
	missingAuthDateSigned := signedTelegramData(t, missingAuthDate)

	badID := signedTelegramData(t, func() map[string]string {
		d := validTelegramData(now.Unix() - 10)
		d["id"] = "abc"
		return d
	}())
	zeroID := signedTelegramData(t, func() map[string]string {
		d := validTelegramData(now.Unix() - 10)
		d["id"] = "0"
		return d
	}())
	missingID := validTelegramData(now.Unix() - 10)
	delete(missingID, "id")
	missingIDSigned := signedTelegramData(t, missingID)

	future := signedTelegramData(t, validTelegramData(now.Unix()+60))

	cases := map[string]struct {
		data  map[string]string
		token string
		want  error
	}{
		"tampered field":    {tampered, testBotToken, ErrInvalidTelegramAuth},
		"wrong token":       {good, "999:other-token", ErrInvalidTelegramAuth},
		"missing hash":      {missingHash, testBotToken, ErrInvalidTelegramAuth},
		"empty token":       {good, "", ErrTelegramDisabled},
		"bad auth_date":     {badAuthDate, testBotToken, ErrInvalidTelegramAuth},
		"missing auth_date": {missingAuthDateSigned, testBotToken, ErrInvalidTelegramAuth},
		"bad id":            {badID, testBotToken, ErrInvalidTelegramAuth},
		"zero id":           {zeroID, testBotToken, ErrInvalidTelegramAuth},
		"missing id":        {missingIDSigned, testBotToken, ErrInvalidTelegramAuth},
		"future auth_date":  {future, testBotToken, ErrInvalidTelegramAuth},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyTelegramLogin(tc.data, tc.token, now); !errors.Is(err, tc.want) {
				t.Fatalf("err=%v, want %v", err, tc.want)
			}
		})
	}
}

func TestTelegramSignatureRejectsGarbage(t *testing.T) {
	data := validTelegramData(testTelegramNow.Unix() - 5)
	for _, hash := range []string{"", "zzzz", "abcd", strings.Repeat("0", 64)} {
		if VerifyTelegramSignature(data, testBotToken, hash) {
			t.Fatalf("hash %q must not verify", hash)
		}
	}
	if VerifyTelegramSignature(data, "", strings.Repeat("0", 64)) {
		t.Fatal("empty bot token must not verify")
	}
	// Верхний регистр hex допустим (DecodeString регистронезависим после ToLower).
	signed := signedTelegramData(t, data)
	if !VerifyTelegramSignature(data, testBotToken, strings.ToUpper(signed["hash"])) {
		t.Fatal("uppercase hex hash must verify")
	}
}
