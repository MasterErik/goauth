// Конфигурация cmd/server из переменных окружения: fail-fast валидация
// (любая ошибка останавливает запуск до открытия соединений). Секреты
// только из env; файлы конфигурации секретов не содержат.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	icrypto "github.com/mastererik/goauth/internal/crypto"
)

// DBConfig — минимальная конфигурация подключения к PostgreSQL для
// одноразовых CLI-команд (-migrate, -bootstrap-clients, -register-client).
type DBConfig struct {
	DatabaseURL         string
	DBMaxConns          int32
	DBMinConns          int32
	DBMaxConnIdleTime   time.Duration
	DBHealthCheckPeriod time.Duration
}

// OIDCClientConfig — описание публичного OIDC-клиента для регистрации в auth.clients.
type OIDCClientConfig struct {
	ClientID               string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	ApplicationType        string
}

// Config — окружение сервера после валидации.
type Config struct {
	DatabaseURL         string
	DBMaxConns          int32
	DBMinConns          int32
	DBMaxConnIdleTime   time.Duration
	DBHealthCheckPeriod time.Duration
	AutoMigrate         bool
	OIDCClients         []OIDCClientConfig
	Issuer              string
	BaseURL             string
	HTTPAddr            string

	MasterKey          []byte
	MasterKeyID        string
	PreviousMasterKeys map[string][]byte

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

	AuthProviders  []string // упорядоченный список провайдеров входа (включая встроенный "email")
	OAuthProviders []OAuthProviderConfig
	LoginLayout    string // stack (default) | providers-first | compact
	Mailer         MailerConfig
}

// MailerConfig — настройки отправки писем подтверждения и сброса пароля.
type MailerConfig struct {
	Kind    string // log (default) или smtp
	Host    string
	Port    int
	User    string
	Pass    string
	From    string
	TLSMode string // starttls (default) или smtps
}

// OAuthProviderConfig — провайдер внешнего входа из env-переменных с
// префиксом OAUTH_<ID>_ (например OAUTH_GOOGLE_CLIENT_ID для id google).
type OAuthProviderConfig struct {
	ID                      string
	Kind                    string // google, github, telegram, oidc, oauth2
	ClientID                string
	ClientSecret            string // опционально: публичный клиент, PKCE S256
	Issuer                  string // непустой => OIDC
	AuthURL                 string
	TokenURL                string
	JWKSURL                 string // пусто => discovery или Issuer+"/.well-known/jwks.json"
	UserInfoURL             string
	EmailsURL               string
	RedirectURL             string // всегда вычисляется из BaseURL + /oauth/<id>/callback
	Scopes                  []string
	OIDC                    bool
	TrustEmailForLinking    bool
	SubjectAsSub            bool
	AllowSignupWithoutEmail bool
}

// Дефолты (prelude): access 15м, refresh 30д, grace 10с, сессия
// absolute 24ч / idle 12ч.
const (
	defaultAccessTTL           = 15 * time.Minute
	defaultRefreshTTL          = 30 * 24 * time.Hour
	defaultRefreshGrace        = 10 * time.Second
	defaultSessionAbsoluteTTL  = 24 * time.Hour
	defaultSessionIdleTTL      = 12 * time.Hour
	defaultUpstreamTimeout     = 10 * time.Second
	defaultSemaphoreCap        = 2
	defaultSMTPPort            = 587
	defaultDBMaxConns          = 3
	defaultDBMinConns          = 0
	defaultDBMaxConnIdleTime   = time.Minute
	defaultDBHealthCheckPeriod = 5 * time.Minute
)

// errConfig — конвейер ошибок конфигурации (все ошибки собираются
// в одну, чтобы fail-fast сообщал обо всём сразу).
type errConfig struct{ errs []error }

func (e *errConfig) addf(format string, args ...any) {
	e.errs = append(e.errs, fmt.Errorf(format, args...))
}

func (e *errConfig) orNil() error { return errors.Join(e.errs...) }

func (c Config) dbConfig() DBConfig {
	return DBConfig{
		DatabaseURL:         c.DatabaseURL,
		DBMaxConns:          c.DBMaxConns,
		DBMinConns:          c.DBMinConns,
		DBMaxConnIdleTime:   c.DBMaxConnIdleTime,
		DBHealthCheckPeriod: c.DBHealthCheckPeriod,
	}
}

// loadDBConfig читает параметры подключения к PostgreSQL без обязательных
// настроек HTTP/OIDC-сервера (для -migrate / -bootstrap-clients / -register-client).
func loadDBConfig(getenv func(string) string) (DBConfig, error) {
	ec := &errConfig{}
	dbCfg := loadDBConfigInto(ec, getenv)
	return dbCfg, ec.orNil()
}

func loadDBConfigInto(ec *errConfig, getenv func(string) string) DBConfig {
	dbCfg := DBConfig{
		DatabaseURL:         strings.TrimSpace(getenv("DATABASE_URL")),
		DBMaxConns:          defaultDBMaxConns,
		DBMinConns:          defaultDBMinConns,
		DBMaxConnIdleTime:   defaultDBMaxConnIdleTime,
		DBHealthCheckPeriod: defaultDBHealthCheckPeriod,
	}
	if dbCfg.DatabaseURL == "" {
		ec.addf("DATABASE_URL is required")
	} else if _, err := url.Parse(dbCfg.DatabaseURL); err != nil {
		ec.addf("DATABASE_URL: %w", err)
	}

	intRangeEnv(ec, getenv, "DB_MAX_CONNS", 1, math.MaxInt32, func(v int) { dbCfg.DBMaxConns = int32(v) })
	intRangeEnv(ec, getenv, "DB_MIN_CONNS", 0, math.MaxInt32, func(v int) { dbCfg.DBMinConns = int32(v) })
	if dbCfg.DBMinConns > dbCfg.DBMaxConns {
		ec.addf("DB_MIN_CONNS (%d) must not exceed DB_MAX_CONNS (%d)", dbCfg.DBMinConns, dbCfg.DBMaxConns)
	}
	dbCfg.DBMaxConnIdleTime = durationEnv(ec, getenv, "DB_MAX_CONN_IDLE_TIME", defaultDBMaxConnIdleTime)
	if dbCfg.DBMaxConnIdleTime <= 0 {
		ec.addf("DB_MAX_CONN_IDLE_TIME must be positive (got %s)", dbCfg.DBMaxConnIdleTime)
	}
	dbCfg.DBHealthCheckPeriod = durationEnv(ec, getenv, "DB_HEALTH_CHECK_PERIOD", defaultDBHealthCheckPeriod)
	if dbCfg.DBHealthCheckPeriod <= 0 {
		ec.addf("DB_HEALTH_CHECK_PERIOD must be positive (got %s)", dbCfg.DBHealthCheckPeriod)
	}
	return dbCfg
}

// loadConfig читает окружение через getenv (в тестах — подставная).
func loadConfig(getenv func(string) string) (Config, error) {
	ec := &errConfig{}
	dbCfg := loadDBConfigInto(ec, getenv)
	cfg := Config{
		DatabaseURL:         dbCfg.DatabaseURL,
		DBMaxConns:          dbCfg.DBMaxConns,
		DBMinConns:          dbCfg.DBMinConns,
		DBMaxConnIdleTime:   dbCfg.DBMaxConnIdleTime,
		DBHealthCheckPeriod: dbCfg.DBHealthCheckPeriod,
		Argon:               icrypto.DefaultPasswordParams(),
		PasswordSemaphore:   defaultSemaphoreCap,
	}

	cfg.Issuer = strings.TrimSpace(getenv("ISSUER"))
	var issuerURL *url.URL
	if cfg.Issuer == "" {
		ec.addf("ISSUER is required")
	} else if u, err := url.Parse(cfg.Issuer); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		ec.addf("ISSUER must be an absolute http(s) URL (got %q)", cfg.Issuer)
	} else {
		issuerURL = u
	}

	cfg.BaseURL = strings.TrimSpace(getenv("BASE_URL"))
	var baseURL *url.URL
	if cfg.BaseURL == "" {
		ec.addf("BASE_URL is required")
	} else if u, err := url.Parse(cfg.BaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Hostname() == "" {
		ec.addf("BASE_URL must be an absolute http(s) URL (got %q)", cfg.BaseURL)
	} else {
		baseURL = u
	}

	// Issuer и BaseURL обязаны совпадать по схеме, хосту и порту (иначе
	// discovery-метаданные, cookie и redirect'ы расходятся с фактическим публичным адресом).
	if issuerURL != nil && baseURL != nil {
		if !strings.EqualFold(issuerURL.Scheme, baseURL.Scheme) ||
			!strings.EqualFold(issuerURL.Hostname(), baseURL.Hostname()) ||
			effectivePort(issuerURL) != effectivePort(baseURL) {
			ec.addf("ISSUER (%q) scheme, host, and port must match BASE_URL (%q)", cfg.Issuer, cfg.BaseURL)
		}
	}

	cfg.MasterKeyID = strings.TrimSpace(getenv("APP_MASTER_KEY_ID"))
	if cfg.MasterKeyID == "" {
		cfg.MasterKeyID = "master"
	}
	if !isValidKeyID(cfg.MasterKeyID) {
		ec.addf("APP_MASTER_KEY_ID: invalid key_id %q", cfg.MasterKeyID)
	}
	var keyErr error
	cfg.MasterKey, keyErr = decodeMasterKey(getenv("APP_MASTER_KEY"))
	if keyErr != nil {
		ec.addf("APP_MASTER_KEY: %w", keyErr)
	}
	cfg.PreviousMasterKeys = parsePreviousMasterKeys(ec, getenv("APP_MASTER_KEY_PREVIOUS"), cfg.MasterKeyID)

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

	cfg.AutoMigrate = boolEnv(ec, getenv, "AUTO_MIGRATE", false)
	cfg.OIDCClients = oidcClientsEnv(ec, getenv)
	cfg.AuthProviders, cfg.OAuthProviders = authProvidersEnv(ec, getenv, cfg.BaseURL)
	cfg.LoginLayout = loginLayoutEnv(ec, getenv)
	cfg.Mailer = mailerEnv(ec, getenv)

	return cfg, ec.orNil()
}

func oidcClientsEnv(ec *errConfig, getenv func(string) string) []OIDCClientConfig {
	raw := strings.TrimSpace(getenv("OIDC_CLIENTS"))
	if raw == "" {
		return nil
	}
	seenIDs := map[string]bool{}
	seenPrefix := map[string]bool{}
	var clients []OIDCClientConfig
	for _, id := range strings.Split(raw, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			ec.addf("OIDC_CLIENTS: empty client id in list")
			continue
		}
		if seenIDs[id] {
			ec.addf("OIDC_CLIENTS: duplicate client id %q", id)
			continue
		}
		prefixKey := providerIDPrefix(id)
		if seenPrefix[prefixKey] {
			ec.addf("OIDC_CLIENTS: duplicate client prefix %q", prefixKey)
			continue
		}
		seenIDs[id] = true
		seenPrefix[prefixKey] = true

		envPrefix := "OIDC_CLIENT_" + prefixKey + "_"
		c, err := buildOIDCClientConfig(
			id,
			getenv(envPrefix+"REDIRECT_URIS"),
			getenv(envPrefix+"POST_LOGOUT_REDIRECT_URIS"),
			getenv(envPrefix+"APPLICATION_TYPE"),
			clientFieldLabels{
				id:         "client_id",
				redirects:  envPrefix + "REDIRECT_URIS",
				postLogout: envPrefix + "POST_LOGOUT_REDIRECT_URIS",
				appType:    envPrefix + "APPLICATION_TYPE",
			},
		)
		if err != nil {
			ec.addf("%v", err)
			continue
		}
		clients = append(clients, c)
	}
	return clients
}

type clientFieldLabels struct {
	id         string
	redirects  string
	postLogout string
	appType    string
}

func buildOIDCClientConfig(id, rawRedirects, rawPostLogout, rawAppType string, labels clientFieldLabels) (OIDCClientConfig, error) {
	id = strings.TrimSpace(id)
	if id == "" || strings.ContainsAny(id, " \t\r\n") {
		return OIDCClientConfig{}, fmt.Errorf("%s is required and must not contain whitespace", labels.id)
	}
	appType := strings.ToLower(strings.TrimSpace(rawAppType))
	if appType == "" {
		appType = "web"
	}
	if appType != "web" && appType != "native" {
		return OIDCClientConfig{}, fmt.Errorf("%s: must be one of web, native (got %q)", labels.appType, appType)
	}
	redirects, err := parseClientURIList(appType, rawRedirects, true, labels.redirects)
	if err != nil {
		return OIDCClientConfig{}, err
	}
	postLogout, err := parseClientURIList(appType, rawPostLogout, false, labels.postLogout)
	if err != nil {
		return OIDCClientConfig{}, err
	}
	return OIDCClientConfig{
		ClientID:               id,
		RedirectURIs:           redirects,
		PostLogoutRedirectURIs: postLogout,
		ApplicationType:        appType,
	}, nil
}

func parseClientURIList(appType, raw string, required bool, fieldName string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if required {
			return nil, fmt.Errorf("%s is required", fieldName)
		}
		return nil, nil
	}
	var out []string
	for _, item := range strings.Split(trimmed, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, fmt.Errorf("%s: empty URI in list", fieldName)
		}
		if err := validateClientURI(appType, item); err != nil {
			return nil, fmt.Errorf("%s: %w", fieldName, err)
		}
		out = append(out, item)
	}
	return out, nil
}

func validateClientURI(appType, raw string) error {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n#") {
		return fmt.Errorf("invalid URI %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("invalid URI %q", raw)
	}
	if appType == "web" {
		if !isValidHTTPURL(raw) {
			return fmt.Errorf("web client URI must be an absolute http(s) URL (got %q)", raw)
		}
		return nil
	}
	if (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && (u.Host == "" || u.Hostname() == "") {
		return fmt.Errorf("native http(s) client URI must include host (got %q)", raw)
	}
	return nil
}

func loginLayoutEnv(ec *errConfig, getenv func(string) string) string {
	layout := strings.ToLower(strings.TrimSpace(getenv("LOGIN_LAYOUT")))
	if layout == "" {
		return "stack"
	}
	switch layout {
	case "stack", "providers-first", "compact":
		return layout
	default:
		ec.addf("LOGIN_LAYOUT: must be one of stack, providers-first, compact (got %q)", layout)
		return "stack"
	}
}

// mailerEnv читает MAILER (log по умолчанию, или smtp) и fail-fast проверяет
// параметры SMTP: при MAILER=log (или неустановленном) любые SMTP_* запрещены,
// при MAILER=smtp валидируются параметры доставки. Пароль/логин никогда не
// печатаются в ошибках.
func mailerEnv(ec *errConfig, getenv func(string) string) MailerConfig {
	kind := strings.ToLower(strings.TrimSpace(getenv("MAILER")))
	if kind == "" {
		kind = "log"
	}
	mc := MailerConfig{Kind: kind}
	switch kind {
	case "log":
		var setSMTP []string
		for _, name := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_FROM", "SMTP_USER", "SMTP_PASS", "SMTP_TLS_MODE"} {
			v := getenv(name)
			if name != "SMTP_PASS" {
				v = strings.TrimSpace(v)
			}
			if v != "" {
				setSMTP = append(setSMTP, name)
			}
		}
		if len(setSMTP) > 0 {
			ec.addf("MAILER=log: SMTP variables (%s) are configured; set MAILER=smtp or unset SMTP_*", strings.Join(setSMTP, ", "))
		}
		return mc
	case "smtp":
	default:
		ec.addf("MAILER: must be one of log, smtp (got %q)", kind)
		return mc
	}

	mc.Host = strings.TrimSpace(getenv("SMTP_HOST"))
	if mc.Host == "" {
		ec.addf("SMTP_HOST is required when MAILER=smtp")
	} else if strings.ContainsAny(mc.Host, " \t\r\n\x00") || (strings.Contains(mc.Host, ":") && net.ParseIP(mc.Host) == nil) {
		ec.addf("SMTP_HOST must be a hostname or IP without port")
	}

	mc.Port = defaultSMTPPort
	if strings.TrimSpace(getenv("SMTP_PORT")) != "" {
		intRangeEnv(ec, getenv, "SMTP_PORT", 1, 65535, func(v int) { mc.Port = v })
	}

	mc.From = strings.TrimSpace(getenv("SMTP_FROM"))
	if mc.From == "" {
		ec.addf("SMTP_FROM is required when MAILER=smtp")
	} else if hasHeaderControl(mc.From) {
		ec.addf("SMTP_FROM must not contain CR/LF")
	} else if addr, err := mail.ParseAddress(mc.From); err != nil || addr.Address == "" {
		ec.addf("SMTP_FROM must be a valid email address")
	}

	mc.User = strings.TrimSpace(getenv("SMTP_USER"))
	mc.Pass = getenv("SMTP_PASS")
	if (mc.User == "") != (mc.Pass == "") {
		ec.addf("SMTP_USER and SMTP_PASS must both be set or both be empty")
	} else if hasHeaderControl(mc.User) || hasHeaderControl(mc.Pass) {
		ec.addf("SMTP_USER and SMTP_PASS must not contain CR/LF")
	}

	mc.TLSMode = strings.ToLower(strings.TrimSpace(getenv("SMTP_TLS_MODE")))
	if mc.TLSMode == "" {
		mc.TLSMode = "starttls"
	}
	if mc.TLSMode != "starttls" && mc.TLSMode != "smtps" {
		ec.addf("SMTP_TLS_MODE: must be one of starttls, smtps (got %q)", mc.TLSMode)
	}
	return mc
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

// authProvidersEnv читает AUTH_PROVIDERS (или обратный алиас OAUTH_PROVIDER_IDS):
// встроенный id "email" включает парольный вход/регистрацию/сброс/смену пароля;
// остальные id читаются как внешние OAuth2/OIDC-провайдеры (OAUTH_<PREFIX>_*).
// Если обе переменные пусты, по умолчанию включается только "email".
func authProvidersEnv(ec *errConfig, getenv func(string) string, baseURL string) ([]string, []OAuthProviderConfig) {
	rawAuth := strings.TrimSpace(getenv("AUTH_PROVIDERS"))
	rawOAuth := strings.TrimSpace(getenv("OAUTH_PROVIDER_IDS"))
	envName := "AUTH_PROVIDERS"
	raw := rawAuth
	if rawAuth != "" && rawOAuth != "" {
		ec.addf("AUTH_PROVIDERS and OAUTH_PROVIDER_IDS cannot both be set; use AUTH_PROVIDERS")
	} else if rawAuth == "" && rawOAuth != "" {
		envName = "OAUTH_PROVIDER_IDS"
		raw = rawOAuth
	}

	var seenPrefix map[string]bool
	knownOAuthIDs := map[string]bool{}
	var authProviders []string
	var providers []OAuthProviderConfig
	emailSeen := false

	if raw == "" {
		authProviders = []string{"email"}
	} else {
		for _, id := range strings.Split(raw, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				ec.addf("%s: empty provider id in list", envName)
				continue
			}
			if strings.EqualFold(id, "email") {
				if emailSeen {
					ec.addf("%s: duplicate provider %q", envName, "email")
					continue
				}
				emailSeen = true
				authProviders = append(authProviders, "email")
				continue
			}
			// Коллизия по env-префиксу: разные id с одинаковым префиксом
			// (Google+google) читали бы одни и те же переменные.
			prefix := providerIDPrefix(id)
			if seenPrefix[prefix] {
				ec.addf("%s: duplicate provider prefix %q", envName, prefix)
				continue
			}
			if seenPrefix == nil {
				seenPrefix = map[string]bool{}
			}
			seenPrefix[prefix] = true
			knownOAuthIDs[id] = true
			authProviders = append(authProviders, id)
			providers = append(providers, oauthProviderEnv(ec, getenv, baseURL, id))
		}
		// Обратная совместимость: legacy OAUTH_PROVIDER_IDS задавал только
		// внешние провайдеры и оставлял парольный вход ("email") включённым.
		if envName == "OAUTH_PROVIDER_IDS" && !emailSeen {
			authProviders = append([]string{"email"}, authProviders...)
		}
	}

	trustEmailIDs := parseProviderIDPolicy(ec, getenv, "OAUTH_TRUST_EMAIL_PROVIDER_IDS", knownOAuthIDs)
	subjectAsSubIDs := parseProviderIDPolicy(ec, getenv, "OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS", knownOAuthIDs)
	for i := range providers {
		if trustEmailIDs[providers[i].ID] {
			if strings.EqualFold(providers[i].ID, "telegram") || providers[i].Kind == "telegram" {
				ec.addf("OAUTH_TRUST_EMAIL_PROVIDER_IDS: provider %q (telegram) does not provide email and cannot be trusted for linking", providers[i].ID)
			} else {
				providers[i].TrustEmailForLinking = true
			}
		}
		providers[i].SubjectAsSub = subjectAsSubIDs[providers[i].ID]
	}
	return authProviders, providers
}

// parseProviderIDPolicy читает список id провайдеров политики goauth и
// проверяет fail-fast, что каждый id присутствует в AUTH_PROVIDERS.
func parseProviderIDPolicy(ec *errConfig, getenv func(string) string, name string, knownIDs map[string]bool) map[string]bool {
	raw := strings.TrimSpace(getenv(name))
	if raw == "" {
		return nil
	}
	set := map[string]bool{}
	for _, id := range strings.Split(raw, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			ec.addf("%s: empty provider id in list", name)
			continue
		}
		if name == "OAUTH_TRUST_EMAIL_PROVIDER_IDS" && strings.EqualFold(id, "telegram") {
			ec.addf("%s: provider %q (telegram) does not provide email and cannot be trusted for linking", name, id)
			continue
		}
		if !knownIDs[id] {
			ec.addf("%s: unknown provider id %q (not in AUTH_PROVIDERS)", name, id)
			continue
		}
		set[id] = true
	}
	return set
}

// effectivePort возвращает явный порт URL или стандартный порт для http/https.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// isValidHTTPURL проверяет, что строка является абсолютным http(s) URL.
func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Hostname() != ""
}

// oauthProviderEnv читает переменные одного провайдера с учётом пресета KIND.
// Для OIDC с непустым ISSUER пустые AUTH_URL/TOKEN_URL допускаются (заполняются
// через OIDC Discovery в main.go); для non-OIDC оба URL обязательны.
func oauthProviderEnv(ec *errConfig, getenv func(string) string, baseURL, id string) OAuthProviderConfig {
	prefix := "OAUTH_" + providerIDPrefix(id) + "_"
	env := func(suffix string) string { return strings.TrimSpace(getenv(prefix + suffix)) }

	p := OAuthProviderConfig{
		ID:           id,
		ClientID:     env("CLIENT_ID"),
		ClientSecret: env("CLIENT_SECRET"),
		Issuer:       env("ISSUER"),
		AuthURL:      env("AUTH_URL"),
		TokenURL:     env("TOKEN_URL"),
		JWKSURL:      env("JWKS_URL"),
		UserInfoURL:  env("USERINFO_URL"),
		EmailsURL:    env("EMAILS_URL"),
		RedirectURL:  strings.TrimRight(baseURL, "/") + "/oauth/" + id + "/callback",
	}

	kind := strings.ToLower(env("KIND"))
	if kind == "" {
		switch id {
		case "google", "github", "telegram":
			kind = id
		default:
			if p.Issuer != "" {
				kind = "oidc"
			} else {
				kind = "oauth2"
			}
		}
	}
	switch kind {
	case "google", "github", "telegram", "oidc", "oauth2":
		p.Kind = kind
	default:
		ec.addf("%sKIND: must be one of google, github, telegram, oidc, oauth2 (got %q)", prefix, kind)
	}

	var defaultScopes []string
	var defaultOIDC bool
	switch p.Kind {
	case "google":
		if p.Issuer == "" {
			p.Issuer = "https://accounts.google.com"
		}
		if p.AuthURL == "" {
			p.AuthURL = "https://accounts.google.com/o/oauth2/v2/auth"
		}
		if p.TokenURL == "" {
			p.TokenURL = "https://oauth2.googleapis.com/token"
		}
		if p.JWKSURL == "" {
			p.JWKSURL = "https://www.googleapis.com/oauth2/v3/certs"
		}
		if p.UserInfoURL == "" {
			p.UserInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
		}
		defaultScopes = []string{"openid", "profile", "email"}
		defaultOIDC = true
	case "github":
		if p.AuthURL == "" {
			p.AuthURL = "https://github.com/login/oauth/authorize"
		}
		if p.TokenURL == "" {
			p.TokenURL = "https://github.com/login/oauth/access_token"
		}
		if p.UserInfoURL == "" {
			p.UserInfoURL = "https://api.github.com/user"
		}
		if p.EmailsURL == "" {
			p.EmailsURL = "https://api.github.com/user/emails"
		}
		defaultScopes = []string{"read:user", "user:email"}
		defaultOIDC = false
	case "telegram":
		if p.Issuer == "" {
			p.Issuer = "https://oauth.telegram.org"
		}
		if p.AuthURL == "" {
			p.AuthURL = "https://oauth.telegram.org/auth"
		}
		if p.TokenURL == "" {
			p.TokenURL = "https://oauth.telegram.org/token"
		}
		if p.JWKSURL == "" {
			p.JWKSURL = "https://oauth.telegram.org/.well-known/jwks.json"
		}
		defaultScopes = []string{"openid", "profile"}
		defaultOIDC = true
	case "oidc":
		defaultScopes = []string{"openid", "profile", "email"}
		defaultOIDC = true
	default:
		defaultScopes = []string{"openid", "profile", "email"}
		defaultOIDC = p.Issuer != ""
	}

	if raw := env("SCOPES"); raw != "" {
		for _, s := range strings.Split(raw, ",") {
			if s = strings.TrimSpace(s); s != "" {
				p.Scopes = append(p.Scopes, s)
			}
		}
	} else {
		p.Scopes = defaultScopes
	}
	p.OIDC = boolEnv(ec, getenv, prefix+"OIDC", defaultOIDC)
	p.AllowSignupWithoutEmail = boolEnv(ec, getenv, prefix+"ALLOW_SIGNUP_WITHOUT_EMAIL", p.Kind == "telegram")

	if p.ClientID == "" {
		ec.addf("%sCLIENT_ID is required", prefix)
	}
	if p.Issuer != "" && !isValidHTTPURL(p.Issuer) {
		ec.addf("%sISSUER must be an absolute http(s) URL (got %q)", prefix, p.Issuer)
	}
	if p.OIDC && p.Issuer == "" {
		ec.addf("%sISSUER is required when OIDC is enabled", prefix)
	}
	if !p.OIDC || p.Issuer == "" {
		if p.AuthURL == "" {
			ec.addf("%sAUTH_URL is required", prefix)
		}
		if p.TokenURL == "" {
			ec.addf("%sTOKEN_URL is required", prefix)
		}
	}
	for _, u := range []struct{ name, val string }{
		{"AUTH_URL", p.AuthURL},
		{"TOKEN_URL", p.TokenURL},
		{"JWKS_URL", p.JWKSURL},
		{"USERINFO_URL", p.UserInfoURL},
		{"EMAILS_URL", p.EmailsURL},
	} {
		if u.val != "" && !isValidHTTPURL(u.val) {
			ec.addf("%s%s must be an absolute http(s) URL (got %q)", prefix, u.name, u.val)
		}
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

// isValidKeyID повторяет инварианты идентификатора ключа internal/crypto
// (непустой, до 64 печатных ASCII-символов без разделителей '|', '/', '\').
func isValidKeyID(id string) bool {
	if id == "" || len(id) > 64 || strings.ContainsAny(id, "|\x00/\\") {
		return false
	}
	for _, r := range id {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// parsePreviousMasterKeys читает опциональный APP_MASTER_KEY_PREVIOUS формата
// "key_id1:key1,key_id2:key2" (ключи декодируются через decodeMasterKey).
// Секреты в сообщения об ошибках не попадают.
func parsePreviousMasterKeys(ec *errConfig, raw, activeID string) map[string][]byte {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	prev := map[string][]byte{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			ec.addf("APP_MASTER_KEY_PREVIOUS: empty entry in list")
			continue
		}
		keyID, rawKey, ok := strings.Cut(entry, ":")
		keyID = strings.TrimSpace(keyID)
		if !ok {
			ec.addf("APP_MASTER_KEY_PREVIOUS: entry must have format key_id:key")
			continue
		}
		if keyID == "" {
			ec.addf("APP_MASTER_KEY_PREVIOUS: empty key_id in entry")
			continue
		}
		if !isValidKeyID(keyID) {
			ec.addf("APP_MASTER_KEY_PREVIOUS: invalid key_id %q", keyID)
			continue
		}
		if keyID == activeID {
			ec.addf("APP_MASTER_KEY_PREVIOUS: key_id %q collides with active APP_MASTER_KEY_ID", keyID)
			continue
		}
		if _, exists := prev[keyID]; exists {
			ec.addf("APP_MASTER_KEY_PREVIOUS: duplicate key_id %q", keyID)
			continue
		}
		decoded, err := decodeMasterKey(rawKey)
		if err != nil {
			ec.addf("APP_MASTER_KEY_PREVIOUS: key %q: %w", keyID, err)
			continue
		}
		prev[keyID] = decoded
	}
	return prev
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
