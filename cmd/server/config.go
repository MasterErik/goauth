// Конфигурация cmd/server из переменных окружения: fail-fast валидация
// (любая ошибка останавливает запуск до открытия соединений). Секреты
// только из env; файлы конфигурации секретов не содержат.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	icrypto "github.com/mastererik/goauth/internal/crypto"
)

// Config — окружение сервера после валидации.
type Config struct {
	DatabaseURL string
	Issuer      string
	BaseURL     string

	MasterKey   []byte
	MasterKeyID string

	AccessTTL          time.Duration
	RefreshTTL         time.Duration
	RefreshGrace       time.Duration
	SessionAbsoluteTTL time.Duration
	SessionIdleTTL     time.Duration

	TrustedProxies    map[string]bool
	TelegramBotToken  string // опционально; логин через Telegram пока не смонтирован
	TOTPIssuer        string
	Argon             icrypto.PasswordParams
	PasswordSemaphore int

	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
}

// Дефолты (prelude): access 15м, refresh 30д, grace 10с, сессия
// absolute 24ч / idle 12ч.
const (
	defaultAccessTTL          = 15 * time.Minute
	defaultRefreshTTL         = 30 * 24 * time.Hour
	defaultRefreshGrace       = 10 * time.Second
	defaultSessionAbsoluteTTL = 24 * time.Hour
	defaultSessionIdleTTL     = 12 * time.Hour
	defaultSemaphoreCap       = 2
)

// errConfig — конвейер ошибок конфигурации (все ошибки собираются
// в одну, чтобы fail-fast сообщал обо всём сразу).
type errConfig struct{ errs []error }

func (e *errConfig) addf(format string, args ...any) {
	e.errs = append(e.errs, fmt.Errorf(format, args...))
}

func (e *errConfig) orNil() error { return errors.Join(e.errs...) }

// loadConfig читает окружение через getenv (в тестах — подставная).
func loadConfig(getenv func(string) string) (Config, error) {
	ec := &errConfig{}
	cfg := Config{
		Argon:             icrypto.DefaultPasswordParams(),
		PasswordSemaphore: defaultSemaphoreCap,
	}

	cfg.DatabaseURL = strings.TrimSpace(getenv("DATABASE_URL"))
	if cfg.DatabaseURL == "" {
		ec.addf("DATABASE_URL is required")
	} else if _, err := url.Parse(cfg.DatabaseURL); err != nil {
		ec.addf("DATABASE_URL: %w", err)
	}

	cfg.Issuer = strings.TrimSpace(getenv("ISSUER"))
	if cfg.Issuer == "" {
		ec.addf("ISSUER is required")
	} else if !strings.HasPrefix(cfg.Issuer, "https://") {
		ec.addf("ISSUER must be an absolute https URL (got %q)", cfg.Issuer)
	}

	cfg.BaseURL = strings.TrimSpace(getenv("BASE_URL"))
	if cfg.BaseURL == "" {
		ec.addf("BASE_URL is required")
	} else if u, err := url.Parse(cfg.BaseURL); err != nil || u.Scheme == "" || u.Host == "" {
		ec.addf("BASE_URL must be an absolute http(s) URL (got %q)", cfg.BaseURL)
	}

	cfg.MasterKeyID = strings.TrimSpace(getenv("APP_MASTER_KEY_ID"))
	if cfg.MasterKeyID == "" {
		cfg.MasterKeyID = "master"
	}
	var keyErr error
	cfg.MasterKey, keyErr = decodeMasterKey(getenv("APP_MASTER_KEY"))
	if keyErr != nil {
		ec.addf("APP_MASTER_KEY: %w", keyErr)
	}

	cfg.AccessTTL = durationEnv(ec, getenv, "ACCESS_TTL", defaultAccessTTL)
	cfg.RefreshTTL = durationEnv(ec, getenv, "REFRESH_TTL", defaultRefreshTTL)
	cfg.RefreshGrace = durationEnv(ec, getenv, "REFRESH_GRACE", defaultRefreshGrace)
	cfg.SessionAbsoluteTTL = durationEnv(ec, getenv, "SESSION_ABSOLUTE_TTL", defaultSessionAbsoluteTTL)
	cfg.SessionIdleTTL = durationEnv(ec, getenv, "SESSION_IDLE_TTL", defaultSessionIdleTTL)
	if cfg.AccessTTL <= 0 || cfg.RefreshTTL <= 0 || cfg.RefreshGrace < 0 ||
		cfg.SessionAbsoluteTTL <= 0 || cfg.SessionIdleTTL <= 0 {
		ec.addf("TTLs must be positive (grace >= 0)")
	}
	if cfg.SessionIdleTTL > cfg.SessionAbsoluteTTL {
		ec.addf("SESSION_IDLE_TTL (%s) must not exceed SESSION_ABSOLUTE_TTL (%s)",
			cfg.SessionIdleTTL, cfg.SessionAbsoluteTTL)
	}

	cfg.TrustedProxies = map[string]bool{}
	if raw := strings.TrimSpace(getenv("TRUSTED_PROXIES")); raw != "" {
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			cfg.TrustedProxies[item] = true
		}
	}

	cfg.TelegramBotToken = strings.TrimSpace(getenv("TELEGRAM_BOT_TOKEN"))
	cfg.TOTPIssuer = strings.TrimSpace(getenv("TOTP_ISSUER"))
	if cfg.TOTPIssuer == "" {
		cfg.TOTPIssuer = "goauth"
	}

	intEnv(ec, getenv, "ARGON_MEMORY_KIB", func(v int) { cfg.Argon.Memory = uint32(v) })
	intEnv(ec, getenv, "ARGON_ITERATIONS", func(v int) { cfg.Argon.Iterations = uint32(v) })
	intEnv(ec, getenv, "ARGON_PARALLELISM", func(v int) { cfg.Argon.Parallelism = uint8(v) })
	intEnv(ec, getenv, "PASSWORD_SEMAPHORE_CAP", func(v int) { cfg.PasswordSemaphore = v })

	cfg.ReadHeaderTimeout = durationEnv(ec, getenv, "HTTP_READ_HEADER_TIMEOUT", 10*time.Second)
	cfg.ReadTimeout = durationEnv(ec, getenv, "HTTP_READ_TIMEOUT", 30*time.Second)
	cfg.WriteTimeout = durationEnv(ec, getenv, "HTTP_WRITE_TIMEOUT", 60*time.Second)
	cfg.IdleTimeout = durationEnv(ec, getenv, "HTTP_IDLE_TIMEOUT", 2*time.Minute)
	cfg.ShutdownTimeout = durationEnv(ec, getenv, "HTTP_SHUTDOWN_TIMEOUT", 10*time.Second)

	return cfg, ec.orNil()
}

// decodeMasterKey принимает hex (64 символа = 32 байта) или base64.
func decodeMasterKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("is required")
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) >= 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) >= 32 {
		return b, nil
	}
	return nil, errors.New("must be hex or base64, at least 32 bytes of key material")
}

// durationEnv читает опциональную duration-переменную.
func durationEnv(ec *errConfig, getenv func(string) string, name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		ec.addf("%s: %w", name, err)
		return def
	}
	return d
}

// intEnv читает опциональную int-переменную.
func intEnv(ec *errConfig, getenv func(string) string, name string, set func(int)) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		ec.addf("%s: %w", name, err)
		return
	}
	if v <= 0 {
		ec.addf("%s must be positive (got %d)", name, v)
		return
	}
	set(v)
}
