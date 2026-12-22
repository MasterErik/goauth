// Package totp — внутренние примитивы TOTP (RFC 6238, SHA1/6 цифр/30с):
// генерация секрета и otpauth URI (без QR PNG), проверка кода с
// anti-replay по last_timestep, резервные коды (только хэши).
// Счётчик неудач и lockout — атомарно через store.TotpStore
// (эталонные сигнатуры store/store.go), серверный стейт — поля store.User.
// Не публикуется наружу; потребители — broker внутри модуля.
package totp

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	pqtotp "github.com/pquerna/otp/totp"

	"github.com/mastererik/goauth/store"
)

// Sentinel-ошибки TOTP-обёртки. Наружу broker отдаёт generic-тексты;
// ErrReplay — алиас store.ErrTOTPReplay, errors.Is работает с обоими.
var (
	ErrNotEnabled     = errors.New("totp: not enabled")
	ErrAlreadyEnabled = errors.New("totp: already enabled")
	ErrNoSecret       = errors.New("totp: no secret")
	ErrLocked         = errors.New("totp: locked after failed attempts")
	ErrInvalidCode    = errors.New("totp: invalid code")
	ErrReplay         = store.ErrTOTPReplay
	ErrInvalidPolicy  = errors.New("totp: invalid policy")
	ErrInvalidBackup  = errors.New("totp: invalid backup code set")
)

// Константы протокола: стандарт TOTP SHA1, 6 цифр, период 30с, skew ±1 шаг
// (совместимо с authenticator-приложениями и totp.Validate pquerna).
const (
	PeriodSeconds   = 30
	Digits          = otp.DigitsSix
	Algorithm       = otp.AlgorithmSHA1
	SecretSizeBytes = 20
	// DefaultBackupCodeCount — сколько резервных кодов выдаётся по умолчанию.
	DefaultBackupCodeCount = 8
)

// Policy — политика защиты от перебора: после MaxFailedAttempts неудач
// блокировка на Lockout. Дефолт 5 / 15 минут.
type Policy struct {
	MaxFailedAttempts int
	Lockout           time.Duration
}

// DefaultPolicy возвращает дефолтную политику 5 неудач / 15 минут.
func DefaultPolicy() Policy {
	return Policy{MaxFailedAttempts: 5, Lockout: 15 * time.Minute}
}

func (p Policy) validate() error {
	if p.MaxFailedAttempts < 1 {
		return fmt.Errorf("%w: max failed attempts must be >= 1", ErrInvalidPolicy)
	}
	if p.Lockout <= 0 {
		return fmt.Errorf("%w: lockout must be positive", ErrInvalidPolicy)
	}
	return nil
}

// State — снимок серверного TOTP-стейта из полей store.User.
type State struct {
	Enabled        bool
	LastTimestep   int64
	FailedAttempts int
	LockedUntil    *time.Time
}

// StateFromUser строит снимок из пользователя хранилища.
func StateFromUser(u store.User) State {
	return State{
		Enabled:        u.TotpEnabled,
		LastTimestep:   u.TotpLastTimestep,
		FailedAttempts: u.TotpFailedAttempts,
		LockedUntil:    u.TotpLockedUntil,
	}
}

// Locked — чистая проверка блокировки на момент now (зеркалит CASE в SQL
// store/postgres totpRegisterFailure: блокировка действует, пока
// totp_locked_until > now).
func (s State) Locked(now time.Time) bool {
	return s.LockedUntil != nil && s.LockedUntil.After(now)
}

// FailureNext — чистая функция следующего состояния после неудачи; зеркалит
// SQL-атомарный инкремент totpRegisterFailure store/postgres:
// пока действует блокировка счётчик не растёт; после истечения предыдущей
// блокировки (LockedUntil <= now) начинается новый цикл (счётчик = 1,
// LockedUntil сбрасывается в nil либо сразу ставится now+lockout при
// MaxFailedAttempts <= 1). Авторитетное обновление в проде делает
// store.TotpStore.RegisterTOTPFailure.
func FailureNext(s State, now time.Time, p Policy) (next State, locked bool) {
	next = s
	if s.Locked(now) {
		return next, true
	}
	if s.LockedUntil != nil {
		// Предыдущая блокировка истекла (LockedUntil <= now): новый цикл.
		next.FailedAttempts = 1
		next.LockedUntil = nil
	} else {
		next.FailedAttempts++
	}
	if next.FailedAttempts >= p.MaxFailedAttempts {
		until := now.Add(p.Lockout)
		next.LockedUntil = &until
		return next, true
	}
	return next, false
}

// GenerateSecret создаёт новый секрет и otpauth:// URI для него.
// Секрет — base32-строка pquerna; PNG/QR здесь запрещены (рисует клиент),
// в лог секрет и URI не попадают.
func GenerateSecret(issuer, accountName string) (secret string, otpauthURL string, err error) {
	key, err := pqtotp.Generate(pqtotp.GenerateOpts{
		Issuer:      issuer,
		AccountName: accountName,
		Period:      PeriodSeconds,
		Digits:      Digits,
		Algorithm:   Algorithm,
		SecretSize:  SecretSizeBytes,
	})
	if err != nil {
		return "", "", fmt.Errorf("totp: generate secret: %w", err)
	}
	return key.Secret(), key.URL(), nil
}

// Timestep возвращает шаг TOTP для момента t (секунды/период).
func Timestep(t time.Time) int64 {
	return t.Unix() / PeriodSeconds
}

// CodeAt генерирует код для конкретного шага (counter) — используется
// broker-тестами и Match; в проде коды принимает только Match через now.
func CodeAt(secret string, counter int64) (string, error) {
	if counter < 0 {
		return "", fmt.Errorf("totp: negative counter")
	}
	code, err := hotp.GenerateCodeCustom(secret, uint64(counter), hotp.ValidateOpts{Digits: Digits, Algorithm: Algorithm})
	if err != nil {
		return "", fmt.Errorf("totp: generate code: %w", err)
	}
	return code, nil
}

// normalizeCode убирает пробелы (группировка "123 456" от пользователя).
func normalizeCode(code string) string {
	return strings.ReplaceAll(code, " ", "")
}

// Match — чистая проверка кода в момент at со skew ±1 шаг: возвращает
// совпавший шаг или (0,false). Анти-replay вызывающая сторона обеспечивает
// сравнением шага с last_timestep и атомарным UpdateTOTPLastTimestep.
func Match(secret, code string, at time.Time) (int64, bool) {
	code = normalizeCode(code)
	if len(code) != 6 || secret == "" {
		return 0, false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	step := Timestep(at)
	for _, counter := range []int64{step, step - 1, step + 1} {
		if counter < 0 {
			continue
		}
		candidate, err := hotp.GenerateCodeCustom(secret, uint64(counter), hotp.ValidateOpts{Digits: Digits, Algorithm: Algorithm})
		if err != nil {
			return 0, false
		}
		if constantTimeEqual(candidate, code) {
			return counter, true
		}
	}
	return 0, false
}

// constantTimeEqual — постоянное время для кодов равной длины (6 цифр).
func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
