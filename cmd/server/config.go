// Конфигурация cmd/server из переменных окружения: fail-fast валидация
// (любая ошибка останавливает запуск до открытия соединений). Секреты
// только из env; файлы конфигурации секретов не содержат.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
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
	HTTPAddr    string

	MasterKey   []byte
	MasterKeyID string

	AccessTTL          time.Duration
	RefreshTTL         time.Duration
	RefreshGrace       time.Duration
	SessionAbsoluteTTL time.Duration
	SessionIdleTTL     time.Duration
	UpstreamTimeout    time.Duration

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

	OAuthProviders []OAuthProviderConfig // порядок из OAUTH_PROVIDER_IDS
}

// OAuthProviderConfig — провайдер внешнего входа из env-переменных с
// префиксом OAUTH_<ID>_ (например OAUTH_GOOGLE_CLIENT_ID для id google).
type OAuthProviderConfig struct {
	ID                   string
	ClientID             string
	ClientSecret         string // опционально: публичный клиент, PKCE S256
	Issuer               string // непустой => OIDC
	AuthURL              string
	TokenURL             string
	JWKSURL              string // пусто => broker выводит из Issuer
	UserInfoURL          string
	RedirectURL          string // пусто => BaseURL + /oauth/<id>/callback
	Scopes               []string
	OIDC                 bool
	TrustEmailForLinking bool
	SubjectAsSub         bool
}

// Дефолты (prelude): access 15м, refresh 30д, grace 10с, сессия
// absolute 24ч / idle 12ч.
const (
	defaultAccessTTL          = 15 * time.Minute
	defaultRefreshTTL         = 30 * 24 * time.Hour
	defaultRefreshGrace       = 10 * time.Second
	defaultSessionAbsoluteTTL = 24 * time.Hour
	defaultSessionIdleTTL     = 12 * time.Hour
	defaultUpstreamTimeout    = 10 * time.Second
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
	} else if u, err := url.Parse(cfg.Issuer); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		ec.addf("ISSUER must be an absolute http(s) URL (got %q)", cfg.Issuer)
	}

	cfg.BaseURL = strings.TrimSpace(getenv("BASE_URL"))
	if cfg.BaseURL == "" {
		ec.addf("BASE_URL is required")
	} else if u, err := url.Parse(cfg.BaseURL); err != nil || u.Scheme == "" || u.Host == "" {
		ec.addf("BASE_URL must be an absolute http(s) URL (got %q)", cfg.BaseURL)
	}

	// Issuer и BaseURL — один host (иначе discovery-метаданные и redirect'ы
	// расходятся с фактическим публичным адресом).
	if iu, iuErr := url.Parse(cfg.Issuer); iuErr == nil && cfg.Issuer != "" {
		if bu, buErr := url.Parse(cfg.BaseURL); buErr == nil && cfg.BaseURL != "" && iu.Hostname() != bu.Hostname() {
			ec.addf("ISSUER host (%q) must match BASE_URL host (%q)", iu.Host, bu.Host)
		}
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
	cfg.UpstreamTimeout = durationEnv(ec, getenv, "UPSTREAM_TIMEOUT", defaultUpstreamTimeout)
	if cfg.AccessTTL <= 0 || cfg.RefreshTTL <= 0 || cfg.RefreshGrace < 0 ||
		cfg.SessionAbsoluteTTL <= 0 || cfg.SessionIdleTTL <= 0 || cfg.UpstreamTimeout <= 0 {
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
			if _, _, err := net.ParseCIDR(item); err != nil && net.ParseIP(item) == nil {
				ec.addf("TRUSTED_PROXIES: %q must be an IP or CIDR", item)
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

	intRangeEnv(ec, getenv, "ARGON_MEMORY_KIB", 1, 1<<20, func(v int) { cfg.Argon.Memory = uint32(v) })
	intRangeEnv(ec, getenv, "ARGON_ITERATIONS", 1, 64, func(v int) { cfg.Argon.Iterations = uint32(v) })
	intRangeEnv(ec, getenv, "ARGON_PARALLELISM", 1, 255, func(v int) { cfg.Argon.Parallelism = uint8(v) })
	intEnv(ec, getenv, "PASSWORD_SEMAPHORE_CAP", func(v int) { cfg.PasswordSemaphore = v })

	cfg.HTTPAddr = strings.TrimSpace(getenv("HTTP_ADDR"))
	if cfg.HTTPAddr == "" {
		cfg.HTTPAddr = ":8080"
	}
	cfg.ReadHeaderTimeout = durationEnv(ec, getenv, "HTTP_READ_HEADER_TIMEOUT", 10*time.Second)
	cfg.ReadTimeout = durationEnv(ec, getenv, "HTTP_READ_TIMEOUT", 30*time.Second)
	cfg.WriteTimeout = durationEnv(ec, getenv, "HTTP_WRITE_TIMEOUT", 60*time.Second)
	cfg.IdleTimeout = durationEnv(ec, getenv, "HTTP_IDLE_TIMEOUT", 2*time.Minute)
	cfg.ShutdownTimeout = durationEnv(ec, getenv, "HTTP_SHUTDOWN_TIMEOUT", 10*time.Second)

	cfg.OAuthProviders = oauthProvidersEnv(ec, getenv, cfg.BaseURL)

	return cfg, ec.orNil()
}

// providerIDPrefix — детерминированное преобразование id провайдера в
// префикс env-переменных: заглавные буквы, не-алфанумерные символы — '_'.
func providerIDPrefix(id string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'Z':
			return r
		case r >= 'a' && r <= 'z':
			return r - 32
		default:
			return '_'
		}
	}, id)
}

// oauthProvidersEnv читает OAUTH_PROVIDER_IDS и prefixed-переменные
// OAUTH_<PREFIX>_<SUFFIX>; все ошибки собираются в errConfig.
func oauthProvidersEnv(ec *errConfig, getenv func(string) string, baseURL string) []OAuthProviderConfig {
	raw := strings.TrimSpace(getenv("OAUTH_PROVIDER_IDS"))
	if raw == "" {
		return nil
	}
	var seenPrefix map[string]bool
	var providers []OAuthProviderConfig
	for _, id := range strings.Split(raw, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			ec.addf("OAUTH_PROVIDER_IDS: empty provider id in list")
			continue
		}
		// Коллизия по env-префиксу: разные id с одинаковым префиксом
		// (Google+google) читали бы одни и те же переменные.
		prefix := providerIDPrefix(id)
		if seenPrefix[prefix] {
			ec.addf("OAUTH_PROVIDER_IDS: duplicate provider prefix %q", prefix)
			continue
		}
		if seenPrefix == nil {
			seenPrefix = map[string]bool{}
		}
		seenPrefix[prefix] = true
		providers = append(providers, oauthProviderEnv(ec, getenv, baseURL, id))
	}
	return providers
}

// oauthProviderEnv читает переменные одного провайдера. CLIENT_ID,
// AUTH_URL и TOKEN_URL обязательны; недостающие собираются в одну
// агрегированную ошибку.
func oauthProviderEnv(ec *errConfig, getenv func(string) string, baseURL, id string) OAuthProviderConfig {
	prefix := "OAUTH_" + providerIDPrefix(id) + "_"
	env := func(suffix string) string { return strings.TrimSpace(getenv(prefix + suffix)) }

	p := OAuthProviderConfig{ID: id}
	p.ClientID = env("CLIENT_ID")
	p.ClientSecret = env("CLIENT_SECRET")
	p.Issuer = env("ISSUER")
	p.AuthURL = env("AUTH_URL")
	p.TokenURL = env("TOKEN_URL")
	p.JWKSURL = env("JWKS_URL")
	p.UserInfoURL = env("USERINFO_URL")
	p.RedirectURL = env("REDIRECT_URL")
	if p.RedirectURL == "" {
		p.RedirectURL = strings.TrimRight(baseURL, "/") + "/oauth/" + id + "/callback"
	}
	if raw := env("SCOPES"); raw != "" {
		for _, s := range strings.Split(raw, ",") {
			if s = strings.TrimSpace(s); s != "" {
				p.Scopes = append(p.Scopes, s)
			}
		}
	} else {
		p.Scopes = []string{"openid", "profile", "email"}
	}
	p.OIDC = boolEnv(ec, getenv, prefix+"OIDC", p.Issuer != "")
	p.TrustEmailForLinking = boolEnv(ec, getenv, prefix+"TRUST_EMAIL_FOR_LINKING", false)
	p.SubjectAsSub = boolEnv(ec, getenv, prefix+"SUBJECT_AS_SUB", false)

	if p.ClientID == "" {
		ec.addf("%sCLIENT_ID is required", prefix)
	}
	if p.AuthURL == "" {
		ec.addf("%sAUTH_URL is required", prefix)
	}
	if p.TokenURL == "" {
		ec.addf("%sTOKEN_URL is required", prefix)
	}
	return p
}

// boolEnv читает опциональную bool-переменную.
func boolEnv(ec *errConfig, getenv func(string) string, name string, def bool) bool {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return def
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		ec.addf("%s: must be a boolean (got %q)", name, raw)
		return def
	}
	return b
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

// intRangeEnv читает опциональную int-переменную и проверяет [minVal, maxVal].
func intRangeEnv(ec *errConfig, getenv func(string) string, name string, minVal, maxVal int, set func(int)) {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		ec.addf("%s: %w", name, err)
		return
	}
	if v < minVal || v > maxVal {
		ec.addf("%s must be in [%d, %d] (got %d)", name, minVal, maxVal, v)
		return
	}
	set(v)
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
