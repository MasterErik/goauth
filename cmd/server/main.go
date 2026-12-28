// Command server — точка входа приложения goauth: конфигурация из env
// (fail-fast), wiring postgres/broker/oidc/web, http.Server с таймаутами
// из конфига и graceful shutdown по SIGINT/SIGTERM.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mastererik/goauth/broker"
	dbpkg "github.com/mastererik/goauth/db"
	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/oidc"
	"github.com/mastererik/goauth/store"
	"github.com/mastererik/goauth/store/postgres"
	"github.com/mastererik/goauth/web"
)

const (
	defaultHTTPPort    = "8080"
	healthcheckTimeout = 2 * time.Second
	maxHTTPHeaderBytes = 32 << 10
)

// buildCommit задаётся при сборке через -ldflags "-X main.buildCommit=<sha>".
var buildCommit = "dev"

// logMailer — Mailer без SMTP: письма не отправляются, факт регистрации/
// сброса фиксируется в лог. Ссылки писем (содержат токен) в лог не
// пишутся. Для продакшена используйте MAILER=smtp (mailer_smtp.go);
// наружу страницы регистрации/сброса остаются generic в обоих случаях.
type logMailer struct{}

func (logMailer) SendEmailConfirmation(_ context.Context, to string, _ string) error {
	slog.Info("email confirmation requested", "to", to)
	return nil
}

func (logMailer) SendPasswordReset(_ context.Context, to string, _ string) error {
	slog.Info("password reset requested", "to", to)
	return nil
}

// brokerKeyringAdapter адаптирует *icrypto.Keyring к broker.EnvelopeKeyring
// с сохранением байт-в-байт формата конверта и AAD.
type brokerKeyringAdapter struct{ kr *icrypto.Keyring }

func (a brokerKeyringAdapter) Encrypt(purpose string, aad broker.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a brokerKeyringAdapter) Decrypt(purpose string, aad broker.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

// oidcKeyringAdapter адаптирует *icrypto.Keyring к oidc.EnvelopeKeyring
// с сохранением байт-в-байт формата конверта, AAD и HKDF-субключей.
type oidcKeyringAdapter struct{ kr *icrypto.Keyring }

func (a oidcKeyringAdapter) Encrypt(purpose string, aad oidc.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a oidcKeyringAdapter) Decrypt(purpose string, aad oidc.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

func (a oidcKeyringAdapter) DeriveKey(purpose, keyID string) ([]byte, error) {
	return a.kr.DeriveKey(purpose, keyID)
}

func (a oidcKeyringAdapter) ActiveKeyID() string {
	return a.kr.ActiveKeyID()
}

var (
	_ broker.EnvelopeKeyring = brokerKeyringAdapter{}
	_ broker.PasswordHasher  = (*icrypto.PasswordHasher)(nil)
	_ oidc.EnvelopeKeyring   = oidcKeyringAdapter{}
)

func main() {
	if err := execute(os.Args[1:], os.LookupEnv, os.Stdout); err != nil {
		slog.Error("server exited with error", "err", err)
		os.Exit(1)
	}
}

func execute(args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	fs := flag.NewFlagSet("goauth-server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	healthcheck := fs.Bool("healthcheck", false, "probe local /healthz endpoint and exit")
	envFile := fs.String("env-file", "", "path to external .env file (fallback: ENV_FILE)")
	checkConfig := fs.Bool("check-config", false, "validate configuration and exit")
	migrate := fs.Bool("migrate", false, "apply embedded database migrations and exit")
	bootstrapClients := fs.Bool("bootstrap-clients", false, "upsert OIDC clients from OIDC_CLIENTS env and exit")
	registerClient := fs.Bool("register-client", false, "upsert single OIDC client from flags and exit")
	clientID := fs.String("client-id", "", "client_id for -register-client")
	redirectURIs := fs.String("redirect-uris", "", "comma-separated redirect URIs for -register-client")
	postLogoutURIs := fs.String("post-logout-uris", "", "comma-separated post-logout redirect URIs for -register-client")
	applicationType := fs.String("application-type", "web", "application_type (web|native) for -register-client")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	getenv, fileVars, envSource, err := resolveEnvLookup(*envFile, lookupEnv)
	if err != nil {
		return err
	}

	hasDBAction := *migrate || *bootstrapClients || *registerClient
	if *healthcheck {
		if *checkConfig || hasDBAction {
			return errors.New("-healthcheck cannot be combined with other action flags")
		}
		return runHealthcheck(getenv("HTTP_ADDR"))
	}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	if *checkConfig {
		if hasDBAction {
			return errors.New("-check-config cannot be combined with -migrate, -bootstrap-clients, or -register-client")
		}
		return runCheckConfig(getenv, lookupEnv, fileVars, envSource, stdout)
	}

	if hasDBAction {
		var singleClient *OIDCClientConfig
		if *registerClient {
			c, err := buildOIDCClientConfig(*clientID, *redirectURIs, *postLogoutURIs, *applicationType, clientFieldLabels{
				id:         "-client-id",
				redirects:  "-redirect-uris",
				postLogout: "-post-logout-uris",
				appType:    "-application-type",
			})
			if err != nil {
				return fmt.Errorf("register-client: %w", err)
			}
			singleClient = &c
		}
		return runDBActions(getenv, *migrate, *bootstrapClients, singleClient)
	}

	return run(getenv, lookupEnv, fileVars, envSource)
}

func runCheckConfig(getenv func(string) string, lookupEnv func(string) (string, bool), fileVars map[string]string, envSource string, stdout io.Writer) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := validateMemLimitFromEnvFile(lookupEnv, fileVars); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if _, err := buildKeyring(cfg); err != nil {
		return fmt.Errorf("keyring: %w", err)
	}

	type clientSummary struct {
		ClientID        string `json:"client_id"`
		ApplicationType string `json:"application_type"`
		Redirects       int    `json:"redirect_uris"`
	}
	clients := make([]clientSummary, 0, len(cfg.OIDCClients))
	for _, c := range cfg.OIDCClients {
		clients = append(clients, clientSummary{
			ClientID:        c.ClientID,
			ApplicationType: c.ApplicationType,
			Redirects:       len(c.RedirectURIs),
		})
	}
	summary := struct {
		Status        string          `json:"status"`
		Commit        string          `json:"commit"`
		EnvFile       string          `json:"env_file,omitempty"`
		Issuer        string          `json:"issuer"`
		BaseURL       string          `json:"base_url"`
		HTTPAddr      string          `json:"http_addr"`
		AutoMigrate   bool            `json:"auto_migrate"`
		AuthProviders []string        `json:"auth_providers"`
		LoginLayout   string          `json:"login_layout"`
		Mailer        string          `json:"mailer"`
		OIDCClients   []clientSummary `json:"oidc_clients,omitempty"`
	}{
		Status:        "ok",
		Commit:        buildCommit,
		EnvFile:       envSource,
		Issuer:        cfg.Issuer,
		BaseURL:       cfg.BaseURL,
		HTTPAddr:      cfg.HTTPAddr,
		AutoMigrate:   cfg.AutoMigrate,
		AuthProviders: cfg.AuthProviders,
		LoginLayout:   cfg.LoginLayout,
		Mailer:        cfg.Mailer.Kind,
		OIDCClients:   clients,
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(summary)
}

func runDBActions(getenv func(string) string, migrate, bootstrapClients bool, singleClient *OIDCClientConfig) error {
	dbCfg, err := loadDBConfig(getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	var clients []OIDCClientConfig
	if bootstrapClients {
		ec := &errConfig{}
		clients = oidcClientsEnv(ec, getenv)
		if err := ec.orNil(); err != nil {
			return fmt.Errorf("config: %w", err)
		}
		if len(clients) == 0 {
			slog.Info("no OIDC_CLIENTS configured; nothing to bootstrap")
		}
	}
	if singleClient != nil {
		clients = append(clients, *singleClient)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := openPostgres(ctx, dbCfg)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer func() { _ = db.Close() }() // закрываем пул перед выходом CLI-команды

	if migrate {
		res, err := db.Migrate(ctx, dbpkg.Migrations)
		if err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
		slog.Info("database migrations applied",
			"applied_count", len(res.Applied),
			"applied_versions", res.Applied,
			"current_version", res.CurrentVersion,
			"total_migrations", res.Total)
	}
	if len(clients) > 0 {
		if err := upsertOIDCClients(ctx, db, clients); err != nil {
			return err
		}
	}
	return nil
}

func openPostgres(ctx context.Context, cfg DBConfig) (*postgres.DB, error) {
	return postgres.Open(ctx, cfg.DatabaseURL, postgres.PoolConfig{
		MaxConns:          cfg.DBMaxConns,
		MinConns:          cfg.DBMinConns,
		MaxConnIdleTime:   cfg.DBMaxConnIdleTime,
		HealthCheckPeriod: cfg.DBHealthCheckPeriod,
	})
}

func upsertOIDCClients(ctx context.Context, upserter store.ClientUpserter, clients []OIDCClientConfig) error {
	for _, c := range clients {
		if err := upserter.UpsertClient(ctx, store.Client{
			ClientID:               c.ClientID,
			RedirectURIs:           c.RedirectURIs,
			PostLogoutRedirectURIs: c.PostLogoutRedirectURIs,
			ApplicationType:        c.ApplicationType,
		}); err != nil {
			return fmt.Errorf("upsert client %q: %w", c.ClientID, err)
		}
		slog.Info("oidc client configured", "client_id", c.ClientID, "application_type", c.ApplicationType, "redirect_uris", len(c.RedirectURIs))
	}
	return nil
}

// healthcheckURL безопасно извлекает порт из HTTP_ADDR (дефолт :8080) и строит
// локальный URL http://127.0.0.1:<port>/healthz для HEALTHCHECK в distroless.
func healthcheckURL(addr string) string {
	port := defaultHTTPPort
	addr = strings.TrimSpace(addr)
	if addr != "" {
		if _, rawPort, err := net.SplitHostPort(addr); err == nil {
			if p, err := strconv.Atoi(rawPort); err == nil && p >= 1 && p <= 65535 {
				port = strconv.Itoa(p)
			}
		}
	}
	return "http://127.0.0.1:" + port + "/healthz"
}

// runHealthcheck выполняет GET на локальный /healthz с таймаутом 2s без
// следования редиректам и возвращает nil только при 200 OK.
func runHealthcheck(addr string) error {
	return runHealthcheckWithTimeout(addr, healthcheckTimeout)
}

func runHealthcheckWithTimeout(addr string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthcheckURL(addr), nil)
	if err != nil {
		return fmt.Errorf("healthcheck build request: %w", err)
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()                    // закрытие тела для освобождения соединения
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024)) // дренируем короткое тело ответа
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck unexpected status: %d", resp.StatusCode)
	}
	return nil
}

func newHTTPServer(cfg Config, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
	}
}

func run(getenv func(string) string, lookupEnv func(string) (string, bool), fileVars map[string]string, envSource string) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := applyMemLimitFromEnvFile(lookupEnv, fileVars); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	slog.Info("config loaded",
		"commit", buildCommit,
		"env_file", envSource,
		"issuer", cfg.Issuer, "base_url", cfg.BaseURL,
		"access_ttl", cfg.AccessTTL.String(), "session_idle_ttl", cfg.SessionIdleTTL.String(),
		"trusted_proxies", len(cfg.TrustedProxies),
		"auth_providers", cfg.AuthProviders,
		"oidc_clients", len(cfg.OIDCClients),
		"auto_migrate", cfg.AutoMigrate,
		"login_layout", cfg.LoginLayout,
		"mailer", cfg.Mailer.Kind)

	// Ключи и хэширование.
	kr, err := buildKeyring(cfg)
	if err != nil {
		return fmt.Errorf("keyring: %w", err)
	}
	hasher, err := icrypto.NewPasswordHasher(cfg.Argon, cfg.PasswordSemaphore)
	if err != nil {
		return fmt.Errorf("hasher: %w", err)
	}

	// Хранилище (postgres: пользователи, сессии, токены, OIDC-runtime,
	// федеративные идентичности — один *DB реализует все интерфейсы).
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	db, err := openPostgres(ctx, cfg.dbConfig())
	cancel()
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer func() { _ = db.Close() }() // закрытие пула при завершении сервера

	if cfg.AutoMigrate {
		migCtx, migCancel := context.WithTimeout(context.Background(), 60*time.Second)
		res, err := db.Migrate(migCtx, dbpkg.Migrations)
		migCancel()
		if err != nil {
			return fmt.Errorf("auto migrate: %w", err)
		}
		slog.Info("database migrations checked",
			"applied_count", len(res.Applied),
			"current_version", res.CurrentVersion,
			"total_migrations", res.Total)
	}
	if len(cfg.OIDCClients) > 0 {
		clientCtx, clientCancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := upsertOIDCClients(clientCtx, db, cfg.OIDCClients)
		clientCancel()
		if err != nil {
			return err
		}
	}

	mailer, err := buildMailer(cfg)
	if err != nil {
		return fmt.Errorf("mailer: %w", err)
	}

	// Брокер: бизнес-логика + федеративный вход.
	bcfg := broker.DefaultConfig()
	bcfg.BaseURL = cfg.BaseURL
	bcfg.Mailer = mailer
	bcfg.Users = db
	bcfg.Sessions = db
	bcfg.Refresh = db
	bcfg.EmailTokens = db
	bcfg.Totp = db
	bcfg.BackupCodes = db
	bcfg.Federated = db
	bcfg.Hasher = hasher
	bcfg.Keyring = brokerKeyringAdapter{kr: kr}
	bcfg.SessionTTL = cfg.SessionAbsoluteTTL
	bcfg.RefreshTTL = cfg.RefreshTTL
	bcfg.RefreshGrace = cfg.RefreshGrace
	bcfg.TOTPIssuer = cfg.TOTPIssuer
	bcfg.UpstreamTimeout = cfg.UpstreamTimeout
	// Upstream OAuth-провайдеры: при пустом AuthURL, TokenURL или JWKSURL у OIDC-провайдера
	// дотягиваем метаданные из /.well-known/openid-configuration.
	if err := resolveOIDCDiscovery(context.Background(), &cfg); err != nil {
		return fmt.Errorf("oidc discovery: %w", err)
	}
	var oauthIDs []string
	if len(cfg.OAuthProviders) > 0 {
		bcfg.Providers = make(map[string]broker.OAuthProvider, len(cfg.OAuthProviders))
		for _, p := range cfg.OAuthProviders {
			bcfg.Providers[p.ID] = broker.OAuthProvider{
				ClientID:                p.ClientID,
				ClientSecret:            p.ClientSecret,
				RedirectURL:             p.RedirectURL,
				AuthURL:                 p.AuthURL,
				TokenURL:                p.TokenURL,
				Issuer:                  p.Issuer,
				UserInfoURL:             p.UserInfoURL,
				EmailsURL:               p.EmailsURL,
				JWKSURL:                 p.JWKSURL,
				Scopes:                  p.Scopes,
				OIDC:                    p.OIDC,
				TrustEmailForLinking:    p.TrustEmailForLinking,
				SubjectAsLocalSub:       p.SubjectAsSub,
				AllowSignupWithoutEmail: p.AllowSignupWithoutEmail,
			}
			oauthIDs = append(oauthIDs, p.ID)
		}
	}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		return fmt.Errorf("broker: %w", err)
	}

	// OP (zitadel) поверх тех же хранилищ; Runtime — персистентное
	// состояние OP (переживает рестарт процесса).
	initCtx, initCancel := context.WithTimeout(context.Background(), 15*time.Second)
	provider, storage, err := oidc.NewProvider(initCtx, oidc.Config{
		Issuer:         cfg.Issuer,
		AllowInsecure:  strings.HasPrefix(cfg.Issuer, "http://"),
		Broker:         svc,
		Users:          db,
		Clients:        db,
		Keys:           db,
		Ephemeral:      db,
		Sessions:       db,
		Refresh:        db,
		Runtime:        db,
		Keyring:        oidcKeyringAdapter{kr: kr},
		AccessTokenTTL: cfg.AccessTTL,
		RefreshTTL:     cfg.RefreshTTL,
		RefreshGrace:   cfg.RefreshGrace,
	})
	initCancel()
	if err != nil {
		return fmt.Errorf("oidc provider: %w", err)
	}

	server, err := web.New(web.Config{
		Broker: svc, Provider: provider, Storage: storage,
		Sessions: db, Users: db, SessionToucher: db,
		BaseURL:        cfg.BaseURL,
		SessionIdleTTL: cfg.SessionIdleTTL,
		StateCookieTTL: bcfg.StateCookieTTL,
		TrustedProxies: cfg.TrustedProxies,
		AuthProviders:  cfg.AuthProviders,
		OAuthProviders: oauthIDs,
		LoginLayout:    cfg.LoginLayout,
		HealthCheck:    db.Ping,
	})
	if err != nil {
		return fmt.Errorf("web server: %w", err)
	}

	mux := http.NewServeMux()
	server.Mount(mux)

	httpSrv := newHTTPServer(cfg, mux)

	// Graceful stop: SIGINT/SIGTERM -> прекращение приёма новых
	// соединений -> Shutdown дожидается активных запросов (до таймаута)
	// -> закрытие пула БД -> выход.
	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", httpSrv.Addr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-sigCtx.Done():
		slog.Info("stop signal received")
	}

	drainCtx, drainCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer drainCancel()
	if err := httpSrv.Shutdown(drainCtx); err != nil {
		slog.Error("http drain failed", "err", err)
	}
	slog.Info("server stopped")
	return nil
}

func buildMailer(cfg Config) (broker.Mailer, error) {
	switch cfg.Mailer.Kind {
	case "", "log":
		return logMailer{}, nil
	case "smtp":
		return newSMTPMailer(cfg.Mailer, cfg.UpstreamTimeout)
	default:
		return nil, fmt.Errorf("unknown mailer %q", cfg.Mailer.Kind)
	}
}

func buildKeyring(cfg Config) (*icrypto.Keyring, error) {
	keys := make(map[string][]byte, 1+len(cfg.PreviousMasterKeys))
	for id, key := range cfg.PreviousMasterKeys {
		if id == cfg.MasterKeyID {
			return nil, fmt.Errorf("previous master key_id %q collides with active key_id", id)
		}
		keys[id] = key
	}
	keys[cfg.MasterKeyID] = cfg.MasterKey
	return icrypto.NewKeyring(keys, cfg.MasterKeyID)
}

type oidcDiscoveryDocument struct {
	Issuer      string `json:"issuer"`
	AuthURL     string `json:"authorization_endpoint"`
	TokenURL    string `json:"token_endpoint"`
	JWKSURL     string `json:"jwks_uri"`
	UserInfoURL string `json:"userinfo_endpoint"`
}

// resolveOIDCDiscovery для OIDC-провайдеров с пустым AuthURL, TokenURL или JWKSURL
// запрашивает <ISSUER>/.well-known/openid-configuration (лимит 256 KiB),
// проверяет doc.Issuer == p.Issuer и валидность http(s) URL, заполняя
// пустые AuthURL, TokenURL, JWKSURL, UserInfoURL до вызова broker.NewAuthService.
func resolveOIDCDiscovery(ctx context.Context, cfg *Config) error {
	timeout := cfg.UpstreamTimeout
	if timeout <= 0 {
		timeout = defaultUpstreamTimeout
	}
	client := &http.Client{Timeout: timeout}
	for i := range cfg.OAuthProviders {
		p := &cfg.OAuthProviders[i]
		if !p.OIDC || (p.AuthURL != "" && p.TokenURL != "" && p.JWKSURL != "") {
			continue
		}
		if p.Issuer == "" {
			return fmt.Errorf("provider %q: issuer is required for OIDC discovery", p.ID)
		}
		if err := fetchOIDCDiscovery(ctx, client, timeout, p); err != nil {
			return err
		}
	}
	return nil
}

func fetchOIDCDiscovery(ctx context.Context, client *http.Client, timeout time.Duration, p *OAuthProviderConfig) error {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	wellKnown := strings.TrimRight(p.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return fmt.Errorf("provider %q: build discovery request: %w", p.ID, err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("provider %q: discovery request: %w", p.ID, err)
	}
	defer func() { _ = resp.Body.Close() }() // закрытие тела для возврата соединения в пул

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)) // дренируем ошибку без чтения больших тел
		return fmt.Errorf("provider %q: discovery status %d", p.ID, resp.StatusCode)
	}

	var doc oidcDiscoveryDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&doc); err != nil {
		return fmt.Errorf("provider %q: discovery decode: %w", p.ID, err)
	}
	if doc.Issuer != p.Issuer {
		return fmt.Errorf("provider %q: discovery issuer mismatch: got %q, want %q", p.ID, doc.Issuer, p.Issuer)
	}

	authURL := p.AuthURL
	if authURL == "" {
		authURL = doc.AuthURL
	}
	tokenURL := p.TokenURL
	if tokenURL == "" {
		tokenURL = doc.TokenURL
	}
	if !isValidHTTPURL(authURL) {
		return fmt.Errorf("provider %q: discovery invalid authorization_endpoint %q", p.ID, authURL)
	}
	if !isValidHTTPURL(tokenURL) {
		return fmt.Errorf("provider %q: discovery invalid token_endpoint %q", p.ID, tokenURL)
	}
	if p.JWKSURL == "" && doc.JWKSURL != "" && !isValidHTTPURL(doc.JWKSURL) {
		return fmt.Errorf("provider %q: discovery invalid jwks_uri %q", p.ID, doc.JWKSURL)
	}
	if p.UserInfoURL == "" && doc.UserInfoURL != "" && !isValidHTTPURL(doc.UserInfoURL) {
		return fmt.Errorf("provider %q: discovery invalid userinfo_endpoint %q", p.ID, doc.UserInfoURL)
	}

	p.AuthURL = authURL
	p.TokenURL = tokenURL
	if p.JWKSURL == "" {
		p.JWKSURL = doc.JWKSURL
	}
	if p.UserInfoURL == "" {
		p.UserInfoURL = doc.UserInfoURL
	}
	return nil
}
