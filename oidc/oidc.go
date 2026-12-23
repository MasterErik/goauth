// Package oidc — zitadel/oidc/v3 OP поверх store-интерфейсов локального
// хранилища: адаптер op.Storage (storage.go), клиент из store.Client
// (client.go), ключи из auth.signing_keys (keys.go) и login-seam для
// web-слоя (login.go). OP-handler монтируется в пакете web (этап 6).
//
// Публичный пакет; контракт — .hermes/plans/goauth/prelude.md (VERSION 1)
// с поправками этапа 5 (см. отчёт ## task-5): issuer только из конфига
// (StaticIssuer, Host/Forwarded игнорируются), RS256 запинен, PKCE S256
// обязателен, access TTL 15 мин, aud из конфига.
//
// Известные отклонения zitadel v3.51.8 от prelude (зафиксированы в отчёте
// этапа 5): заголовок typ выпускаемых JWT — "JWT", а не "at+jwt" (Signer-
// FromKey хардкодит WithType("JWT"), опции нет). Runtime-состояние
// адаптера (этап 6) персистится через store.OIDCRuntimeStore, когда Config.
// Runtime задан (cmd/server передаёт store/postgres): pending auth-requests,
// меты refresh/access-токенов и tombstones кодов переживают рестарт;
// коды при этом атомарно погашаются в БД через EphemeralStore.ConsumeAuthCode.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/store"
)

// Назначения конвертного шифрования и HKDF-вывода субключей
// (совпадают с internal/crypto).
const (
	PurposeSigningKey = "signing-key"
	PurposeOPCrypto   = "op-crypto"
)

// AAD — дополнительные аутентифицированные данные конверта (строка).
// Для ключей подписи: "purpose:signing-key:<kid>".
type AAD string

// Bytes возвращает байтовое представление AAD для AEAD (AES-GCM).
func (a AAD) Bytes() []byte { return []byte(a) }

// EnvelopeKeyring — потребительский интерфейс конвертного шифрования
// (private_key_enc ключей подписи) и вывода субключей (CryptoKey OP).
type EnvelopeKeyring interface {
	Encrypt(purpose string, aad AAD, plaintext []byte) ([]byte, error)
	Decrypt(purpose string, aad AAD, envelope []byte) ([]byte, error)
	DeriveKey(purpose, keyID string) ([]byte, error)
	ActiveKeyID() string
}

// Sentinel-ошибки пакета.
var (
	// ErrInvalidConfig — конфигурация невалидна (fail-fast в NewStorage).
	ErrInvalidConfig = errors.New("oidc: invalid config")
	// ErrNoBroker — login-seam требует broker.AuthService, а он не задан.
	ErrNoBroker = errors.New("oidc: broker is required for login helpers")
	// ErrRequestNotFound — pending auth-request не найден или истёк.
	ErrRequestNotFound = errors.New("oidc: auth request not found")
	// ErrRequestDone — auth-request уже завершён логином.
	ErrRequestDone = errors.New("oidc: auth request already completed")
	// ErrPasswordStepRequired — шаг пароля ещё не пройден (нужен TOTP-шаг
	// только после PasswordLogin).
	ErrPasswordStepRequired = errors.New("oidc: password step required before totp step")
	// ErrInvalidLoginResult — CompleteLoginWithResult получил результат,
	// который не является успешным логином (не LoginSuccess).
	ErrInvalidLoginResult = errors.New("oidc: login result is not a successful login")
	// ErrRequestMismatch — результат финализирован для другого запроса
	// входа (res.OIDCRequestID != requestID).
	ErrRequestMismatch = errors.New("oidc: login result belongs to another auth request")
)

// Дефолты конфигурации.
const (
	defaultAccessTokenTTL     = 15 * time.Minute // prelude: access JWT TTL 15 мин
	defaultCodeTTL            = 60 * time.Second // prelude: auth code TTL <= 60s
	maxCodeTTL                = 60 * time.Second
	defaultAuthRequestTTL     = 10 * time.Minute
	defaultRefreshTTL         = 30 * 24 * time.Hour // как broker.DefaultConfig
	defaultRefreshGrace       = 10 * time.Second    // prelude: grace 10s
	defaultAuthCodeGrace      = 10 * time.Second    // окно double-submit без отзыва семьи
	defaultSigningKeyTTL      = 90 * 24 * time.Hour
	defaultSigningKeyBits     = 2048
	defaultSigningKeyCacheTTL = time.Minute
	defaultLoginURL           = "/login"
	defaultAccessSigningAlg   = "RS256"
)

// Config — конфигурация адаптера и провайдера. Нулевые TTL заменяются
// дефолтами; значения RefreshTTL/RefreshGrace обязаны совпадать с
// broker.Config, если web-слой пользуется обоими (ротация идёт через
// store.RefreshStore напрямую, мимо broker.Refresh).
type Config struct {
	// Issuer — единственный источник issuer (https; http только при
	// AllowInsecure). Из Host/Forwarded заголовков issuer НЕ строится.
	Issuer        string
	Audience      string // aud access-токенов; пусто => Issuer
	AllowInsecure bool   // dev-only: разрешить http issuer

	// LoginURL — куда zitadel редиректит /authorize (query request_id=...).
	// Пусто => "/login". Реальную страницу логина монтирует web (этап 6).
	LoginURL                 string
	DefaultLogoutRedirectURI string

	// Broker — бизнес-логика логина (только login-seam; если nil, /token и
	// refresh работают, PasswordLogin/TOTPLogin/CompleteLogin вернут
	// ErrNoBroker).
	Broker *broker.AuthService

	Users     store.UserStore
	Clients   store.ClientStore
	Keys      store.KeyStore
	Ephemeral store.EphemeralStore
	// Sessions необязателен: без него TerminateSession отзывает только
	// refresh-семьи.
	Sessions store.SessionStore
	Refresh  store.RefreshStore
	// Runtime (этап 6) — персистентное состояние OP-адаптера (pending
	// auth-requests, refresh/access-мета, tombstones кодов). nil => всё
	// состояние живёт в памяти процесса (режим тестов/одноразовых
	// инстансов); рестарт процесса тогда теряет OIDC-выданные refresh
	// для /token (брокерные refresh живут в БД и выживают всегда).
	Runtime store.OIDCRuntimeStore

	// Keyring — конверт для private_key_enc ключей подписи и вывод
	// CryptoKey провайдера. Обязателен.
	Keyring   EnvelopeKeyring
	CryptoKey [32]byte // ноль => вывод из Keyring (purpose PurposeOPCrypto)

	AccessTokenTTL     time.Duration // default 15m
	IDTokenTTL         time.Duration // default = AccessTokenTTL
	CodeTTL            time.Duration // default 60s, максимум 60s
	AuthCodeGrace      time.Duration // default 10s (double-submit без отзыва семьи)
	AuthRequestTTL     time.Duration // default 10m (окно pending-авторизации)
	RefreshTTL         time.Duration // default 30d (как broker)
	RefreshGrace       time.Duration // default 10s (как broker)
	SigningKeyTTL      time.Duration // default 90d
	SigningKeyBits     int           // default 2048 (минимум 2048)
	SigningKeyCacheTTL time.Duration // default 1m
	SupportedScopes    []string      // дополнительные scope сверх openid/profile/email/offline_access
	Now                func() time.Time
}

// normalizedConfig — Config с применёнными дефолтами и валидацией.
type normalizedConfig struct {
	cfg           Config
	accessTTL     time.Duration
	idTokenTTL    time.Duration
	codeTTL       time.Duration
	authCodeGrace time.Duration
	authReqTTL    time.Duration
	refreshTTL    time.Duration
	refreshGrace  time.Duration
	keyTTL        time.Duration
	keyBits       int
	keyCacheTTL   time.Duration
	audience      string
	loginURL      string
	cryptoKey     [32]byte
	cryptoKeyID   string
	extraScopes   map[string]bool
	now           func() time.Time
}

func normalizeConfig(cfg Config) (normalizedConfig, error) {
	nc := normalizedConfig{cfg: cfg, extraScopes: map[string]bool{}}
	if err := op.ValidateIssuer(cfg.Issuer, cfg.AllowInsecure); err != nil {
		return nc, fmt.Errorf("%w: issuer: %w", ErrInvalidConfig, err)
	}
	if cfg.Users == nil || cfg.Clients == nil || cfg.Keys == nil || cfg.Ephemeral == nil || cfg.Refresh == nil {
		return nc, fmt.Errorf("%w: user/client/key/ephemeral/refresh stores are required", ErrInvalidConfig)
	}
	if cfg.Keyring == nil {
		return nc, fmt.Errorf("%w: keyring is required", ErrInvalidConfig)
	}
	nc.now = cfg.Now
	if nc.now == nil {
		nc.now = time.Now
	}
	nc.accessTTL = cfg.AccessTokenTTL
	if nc.accessTTL == 0 {
		nc.accessTTL = defaultAccessTokenTTL
	}
	if nc.accessTTL < 0 {
		return nc, fmt.Errorf("%w: access token TTL must be > 0", ErrInvalidConfig)
	}
	nc.idTokenTTL = cfg.IDTokenTTL
	if nc.idTokenTTL == 0 {
		nc.idTokenTTL = nc.accessTTL
	}
	if nc.idTokenTTL < 0 {
		return nc, fmt.Errorf("%w: id token TTL must be > 0", ErrInvalidConfig)
	}
	nc.codeTTL = cfg.CodeTTL
	if nc.codeTTL == 0 {
		nc.codeTTL = defaultCodeTTL
	}
	if nc.codeTTL <= 0 || nc.codeTTL > maxCodeTTL {
		return nc, fmt.Errorf("%w: code TTL must be in (0, %s]", ErrInvalidConfig, maxCodeTTL)
	}
	nc.authCodeGrace = cfg.AuthCodeGrace
	if nc.authCodeGrace == 0 {
		nc.authCodeGrace = defaultAuthCodeGrace
	}
	if nc.authCodeGrace < 0 {
		return nc, fmt.Errorf("%w: auth code grace must be >= 0", ErrInvalidConfig)
	}
	nc.authReqTTL = cfg.AuthRequestTTL
	if nc.authReqTTL == 0 {
		nc.authReqTTL = defaultAuthRequestTTL
	}
	if nc.authReqTTL <= 0 {
		return nc, fmt.Errorf("%w: auth request TTL must be > 0", ErrInvalidConfig)
	}
	nc.refreshTTL = cfg.RefreshTTL
	if nc.refreshTTL == 0 {
		nc.refreshTTL = defaultRefreshTTL
	}
	if nc.refreshTTL <= 0 {
		return nc, fmt.Errorf("%w: refresh TTL must be > 0", ErrInvalidConfig)
	}
	nc.refreshGrace = cfg.RefreshGrace
	if nc.refreshGrace == 0 {
		nc.refreshGrace = defaultRefreshGrace
	}
	if nc.refreshGrace < 0 {
		return nc, fmt.Errorf("%w: refresh grace must be >= 0", ErrInvalidConfig)
	}
	nc.keyTTL = cfg.SigningKeyTTL
	if nc.keyTTL == 0 {
		nc.keyTTL = defaultSigningKeyTTL
	}
	if nc.keyTTL <= 0 {
		return nc, fmt.Errorf("%w: signing key TTL must be > 0", ErrInvalidConfig)
	}
	nc.keyBits = cfg.SigningKeyBits
	if nc.keyBits == 0 {
		nc.keyBits = defaultSigningKeyBits
	}
	if nc.keyBits < 2048 {
		return nc, fmt.Errorf("%w: signing key bits must be >= 2048", ErrInvalidConfig)
	}
	nc.keyCacheTTL = cfg.SigningKeyCacheTTL
	if nc.keyCacheTTL == 0 {
		nc.keyCacheTTL = defaultSigningKeyCacheTTL
	}
	if nc.keyCacheTTL < 0 {
		return nc, fmt.Errorf("%w: signing key cache TTL must be > 0", ErrInvalidConfig)
	}
	nc.audience = strings.TrimSpace(cfg.Audience)
	if nc.audience == "" {
		nc.audience = cfg.Issuer
	}
	nc.loginURL = cfg.LoginURL
	if nc.loginURL == "" {
		nc.loginURL = defaultLoginURL
	}
	nc.cryptoKey = cfg.CryptoKey
	nc.cryptoKeyID = "op"
	if isZeroKey(nc.cryptoKey) {
		activeID := cfg.Keyring.ActiveKeyID()
		sub, err := cfg.Keyring.DeriveKey(PurposeOPCrypto, activeID)
		if err != nil {
			return nc, fmt.Errorf("%w: derive op crypto key: %w", ErrInvalidConfig, err)
		}
		if len(sub) < len(nc.cryptoKey) {
			return nc, fmt.Errorf("%w: derived op crypto key too short (%d bytes)", ErrInvalidConfig, len(sub))
		}
		copy(nc.cryptoKey[:], sub)
		nc.cryptoKeyID = activeID
	}
	for _, s := range cfg.SupportedScopes {
		nc.extraScopes[s] = true
	}
	return nc, nil
}

func isZeroKey(k [32]byte) bool {
	for _, b := range k {
		if b != 0 {
			return false
		}
	}
	return true
}

// DefaultSupportedScopes — discovery scopes_supported по умолчанию.
func supportedScopes(cfg Config) []string {
	scopes := []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess}
	scopes = append(scopes, cfg.SupportedScopes...)
	return scopes
}

// NewStorage собирает адаптер op.Storage поверх store-интерфейсов.
// Ключ подписи при создании НЕ трогается: первый старт — EnsureSigningKey
// (вызывается из NewProvider и лениво из SigningKey).
func NewStorage(cfg Config) (*Storage, error) {
	nc, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	return newStorage(nc), nil
}

// NewProvider собирает zitadel OP: обеспечивает активный ключ подписи
// (advisory-lock в store/postgres), затем создаёт провайдера со статичным
// issuer из конфига и запиненным RS256.
func NewProvider(ctx context.Context, cfg Config) (*op.Provider, *Storage, error) {
	storage, err := NewStorage(cfg)
	if err != nil {
		return nil, nil, err
	}
	if err := storage.EnsureSigningKey(ctx); err != nil {
		return nil, nil, fmt.Errorf("oidc: ensure signing key: %w", err)
	}
	opCfg := &op.Config{
		CryptoKey:                storage.cfg.cryptoKey,
		CryptoKeyId:              storage.cfg.cryptoKeyID,
		CodeMethodS256:           true,
		AuthMethodPost:           false,
		AuthMethodPrivateKeyJWT:  false,
		GrantTypeRefreshToken:    true,
		RequestObjectSupported:   false,
		SupportedScopes:          supportedScopes(cfg),
		SupportedClaims:          op.DefaultSupportedClaims,
		DefaultLogoutRedirectURI: cfg.DefaultLogoutRedirectURI,
	}
	opts := []op.Option{
		op.WithAccessTokenVerifierOpts(op.WithSupportedAccessTokenSigningAlgorithms(defaultAccessSigningAlg)),
		op.WithIDTokenHintVerifierOpts(op.WithSupportedIDTokenHintSigningAlgorithms(defaultAccessSigningAlg)),
	}
	if cfg.AllowInsecure {
		opts = append(opts, op.WithAllowInsecure())
	}
	provider, err := op.NewProvider(opCfg, storage, op.StaticIssuer(cfg.Issuer), opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc: create provider: %w", err)
	}
	return provider, storage, nil
}
