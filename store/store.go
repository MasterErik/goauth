// Package store — driver-free интерфейсы хранилища и их модели.
// Пакет публичный; зависимостей от драйверов БД (pgx, juice) не имеет —
// реализация для PostgreSQL живёт в store/postgres. Сигнатуры —
// контракт из .hermes/plans/goauth/prelude.md.
package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

// Доменные sentinel-ошибки: наружу отдаются они, а не тексты драйвера.
var (
	// ErrNotFound — запрошенная сущность не найдена (или удалена/погашена).
	ErrNotFound = errors.New("store: entity not found")
	// ErrEmailExists — активный пользователь с таким email уже есть.
	ErrEmailExists = errors.New("store: email already exists")
	// ErrTokenReuse — повторное использование ротированного refresh-токена;
	// вызывающая сторона трактует это как компрометацию семьи.
	ErrTokenReuse = errors.New("store: refresh token reuse detected")
	// ErrTokenExpired — токен/код истёк.
	ErrTokenExpired = errors.New("store: token expired")
	// ErrTOTPReplay — TOTP-код старее последнего использованного шага.
	ErrTOTPReplay = errors.New("store: totp timestep replay")
	// ErrNoActiveKey — нет активного ключа подписи.
	ErrNoActiveKey = errors.New("store: no active signing key")
	// ErrConflict — конфликт уникальности, не сводимый к дублю email
	// (например, федеративная линковка пары к другому пользователю) или
	// нарушение внешнего ключа.
	ErrConflict = errors.New("store: conflicting state")
	// ErrInvalidInput — нарушение CHECK-ограничения или некорректные входные данные.
	ErrInvalidInput = errors.New("store: invalid input")
	// ErrInternal — нераспознанная ошибка драйвера/БД; наружу отдаётся
	// без деталей (код/констрейнт/текст PostgreSQL не утекают).
	ErrInternal = errors.New("store: internal error")
)

// HashToken — детерминированное хэширование непрозрачных токенов/кодов
// (cookie-сессии, auth codes, states, refresh). В БД лежат только хэши,
// поэтому и выпускающая, и проверяющая сторона используют одну функцию.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// User — строка auth.users. ID — внутренний ключ; наружу отдаётся только Sub.
type User struct {
	ID                 int64      `column:"id"`
	Sub                string     `column:"sub"`
	EmailNormalized    *string    `column:"email_normalized"`
	EmailVerified      bool       `column:"email_verified"`
	PasswordHash       *string    `column:"password_hash"`
	TotpSecretEnc      []byte     `column:"totp_secret_enc"`
	TotpEnabled        bool       `column:"totp_enabled"`
	TotpLastTimestep   int64      `column:"totp_last_timestep"`
	TotpFailedAttempts int        `column:"totp_failed_attempts"`
	TotpLockedUntil    *time.Time `column:"totp_locked_until"`
	CreatedAt          time.Time  `column:"created_at"`
	UpdatedAt          time.Time  `column:"updated_at"`
	DeletedAt          *time.Time `column:"deleted_at"`
}

// NewUser — данные для CreateUser. Sub пустой означает, что хранилище
// генерирует случайный непрозрачный sub как раньше; непустой используется
// как есть (SubjectAsLocalSub: OAuth-провайдер отдаёт свой subject как sub).
type NewUser struct {
	Sub             string // пусто => store генерирует случайный
	EmailNormalized string
	PasswordHash    string // PHC-хэш (argon2id) из internal/crypto
}

// Client — публичный OIDC-клиент.
type Client struct {
	ClientID               string   `column:"client_id"`
	RedirectURIs           []string `column:"redirect_uris"`
	PostLogoutRedirectURIs []string `column:"post_logout_redirect_uris"`
	ApplicationType        string   `column:"application_type"`
}

// SigningKey — ключ подписи JWT. PrivateKeyEnc — AES-GCM конверт.
type SigningKey struct {
	ID            int64     `column:"id"`
	KID           string    `column:"kid"`
	Alg           string    `column:"alg"`
	Status        string    `column:"status"`
	NotBefore     time.Time `column:"not_before"`
	ExpiresAt     time.Time `column:"expires_at"`
	PublicKey     string    `column:"public_key"`
	PrivateKeyEnc []byte    `column:"private_key_enc"`
}

// Session — stateful-сессия; в БД только хэш id cookie.
type Session struct {
	ID         int64     `column:"id"`
	Sub        string    `column:"sub"`
	AuthTime   time.Time `column:"auth_time"`
	LastSeenAt time.Time `column:"last_seen_at"`
	ExpiresAt  time.Time `column:"expires_at"`
}

// NewSession — данные для CreateSession; TokenHash = HashToken(cookie).
type NewSession struct {
	TokenHash []byte
	Sub       string
	AuthTime  time.Time
	ExpiresAt time.Time
}

// AuthCode — одноразовый код авторизации (TTL <= 60s).
type AuthCode struct {
	CodeHash            []byte    `column:"code_hash"`
	ClientID            string    `column:"client_id"`
	Sub                 string    `column:"sub"`
	RedirectURI         string    `column:"redirect_uri"`
	CodeChallenge       *string   `column:"code_challenge"`
	CodeChallengeMethod *string   `column:"code_challenge_method"`
	Nonce               *string   `column:"nonce"`
	Scope               string    `column:"scope"`
	AuthTime            time.Time `column:"auth_time"`
	ExpiresAt           time.Time `column:"expires_at"`
	FamilyID            string    `column:"family_id"`
}

// NewAuthCode — данные для SaveAuthCode.
type NewAuthCode struct {
	CodeHash            []byte
	ClientID            string
	Sub                 string
	RedirectURI         string
	CodeChallenge       *string
	CodeChallengeMethod *string
	Nonce               *string
	Scope               string
	AuthTime            time.Time
	ExpiresAt           time.Time // обязан быть <= AuthTime + 60s (CHECK в БД)
	FamilyID            string
}

// EphemeralState — state authorize-флоу (одноразово, короткий TTL).
type EphemeralState struct {
	ClientID      string    `column:"client_id"`
	RedirectURI   string    `column:"redirect_uri"`
	CodeChallenge *string   `column:"code_challenge"`
	Nonce         *string   `column:"nonce"`
	Scope         string    `column:"scope"`
	ExpiresAt     time.Time `column:"expires_at"`
}

// NewEphemeralState — данные для SaveEphemeralState.
type NewEphemeralState struct {
	StateHash     []byte
	ClientID      string
	RedirectURI   string
	CodeChallenge *string
	Nonce         *string
	Scope         string
	ExpiresAt     time.Time
}

// RefreshToken — строка auth.refresh_tokens; наружу отдаются только сырые
// токены, сгенерированные хранилищем, и user_id/family_id.
type RefreshToken struct {
	ID           int64      `column:"id"`
	FamilyID     string     `column:"family_id"`
	UserID       int64      `column:"user_id"`
	ExpiresAt    time.Time  `column:"expires_at"`
	RevokedAt    *time.Time `column:"revoked_at"`
	ReplacedByID *int64     `column:"replaced_by_id"`
	GraceUntil   *time.Time `column:"grace_until"`
}

// NewSigningKey — кандидат на создание строки auth.signing_keys
// (этап 5: первый старт под advisory-lock, см. KeyStore.EnsureActiveSigningKey).
type NewSigningKey struct {
	KID           string
	Alg           string
	Status        string // пусто => "active"
	NotBefore     time.Time
	ExpiresAt     time.Time
	PublicKey     string // PEM (PKIX)
	PrivateKeyEnc []byte // AES-GCM конверт (internal/crypto)
}

// UserStore — пользователи. Все методы соблюдают soft-delete семантику:
// удалённые (deleted_at IS NOT NULL) из выборок исключены.
type UserStore interface {
	CreateUser(ctx context.Context, u NewUser) (User, error)               // ErrEmailExists при дубле активного
	UserByEmail(ctx context.Context, emailNormalized string) (User, error) // ErrNotFound; deleted исключён
	UserBySub(ctx context.Context, sub string) (User, error)
	// UserByID — пользователь по внутреннему id (этап 5: refresh-ротации
	// брокера возвращают user_id, OP-адаптеру нужен sub по нему).
	// ErrNotFound; deleted исключён.
	UserByID(ctx context.Context, userID int64) (User, error)
	SetEmailVerified(ctx context.Context, userID int64) error
	UpdatePasswordHash(ctx context.Context, userID int64, phc string) error
	// SoftDeleteUser помечает пользователя удалённым и отзывает сессии/семьи/email-токены
	// в одной транзакции. Идемпотентен: при отсутствующем или уже удалённом userID
	// возвращает nil (ошибка — только при сбое БД/контекста).
	SoftDeleteUser(ctx context.Context, userID int64) error
}

// ClientStore — публичные клиенты OIDC.
type ClientStore interface {
	ClientByID(ctx context.Context, clientID string) (Client, error) // ErrNotFound
}

// ClientUpserter — идемпотентная регистрация/обновление публичного OIDC-клиента
// (CLI/env-инициализация при деплое на пустую БД). Вынесено из ClientStore,
// чтобы не ломать существующие реализации.
type ClientUpserter interface {
	UpsertClient(ctx context.Context, c Client) error
}

// SessionStore — stateful-сессии (cookie), в БД только хэш id.
type SessionStore interface {
	CreateSession(ctx context.Context, s NewSession) (Session, error)     // хранит только hash id
	SessionByTokenHash(ctx context.Context, hash []byte) (Session, error) // ErrNotFound
	RotateSession(ctx context.Context, oldHash, newHash []byte) error     // ErrNotFound
	RevokeUserSessions(ctx context.Context, userID int64) error
}

// EphemeralStore — одноразовые артефакты: auth codes и states authorize-флоу
// (атомарное погашение, TTL кодов <= 60s), плюс резервные коды TOTP.
type EphemeralStore interface {
	SaveAuthCode(ctx context.Context, c NewAuthCode) error
	ConsumeAuthCode(ctx context.Context, codeHash []byte) (AuthCode, error) // DELETE...RETURNING; ErrNotFound
	SaveEphemeralState(ctx context.Context, s NewEphemeralState) error
	ConsumeEphemeralState(ctx context.Context, stateHash []byte) (EphemeralState, error) // ErrNotFound
	ConsumeBackupCode(ctx context.Context, userID int64, codeHash []byte) error          // одноразово; ErrNotFound
	// CleanupExpired — ленивая чистка истёкших oauth_codes и oauth_ephemeral_states
	// (ограниченными батчами).
	CleanupExpired(ctx context.Context) error
}

// KeyStore — ключи подписи JWT.
type KeyStore interface {
	ActiveSigningKey(ctx context.Context) (SigningKey, error) // ErrNoActiveKey
	// SigningKeys — все ключи, валидные сейчас (active и retired с
	// not_before <= now < expires_at), для JWKS (этап 5).
	SigningKeys(ctx context.Context) ([]SigningKey, error)
	// EnsureActiveSigningKey атомарно (pg_advisory_xact_lock в postgres-
	// реализации) возвращает существующий активный ключ либо создаёт
	// candidate первым стартом: параллельные вызовы дают ровно один
	// активный ключ. Candidate используется только если активного нет.
	EnsureActiveSigningKey(ctx context.Context, candidate NewSigningKey) (SigningKey, error)
	// RetireSigningKey переводит активный ключ с указанным kid в статус 'retired';
	// ErrNotFound, если активный ключ с таким kid не найден.
	RetireSigningKey(ctx context.Context, kid string) error
}

// SigningKeyRotator — опциональный интерфейс атомарного обеспечения и ротации
// активного ключа подписи под advisory-lock в одной транзакции: просроченные
// active-ключи переводятся в retired; при остатке жизни > overlap возвращается
// существующий активный ключ без вызова generate; иначе текущий ключ
// переводится в retired и вставляется новый активный ключ.
type SigningKeyRotator interface {
	EnsureOrRotateSigningKey(ctx context.Context, overlap time.Duration, generate func() (NewSigningKey, error)) (SigningKey, error)
}

// EmailTokenKind — вид одноразового email-токена (совпадает с CHECK в БД).
type EmailTokenKind string

const (
	KindConfirmEmail  EmailTokenKind = "confirm_email"
	KindPasswordReset EmailTokenKind = "password_reset"
)

// EmailTokenStore — одноразовые токены email: подтверждение адреса и сброс пароля.
type EmailTokenStore interface {
	Issue(ctx context.Context, userID int64, kind EmailTokenKind) (token string, err error)
	Consume(ctx context.Context, kind EmailTokenKind, token string) (userID int64, err error) // ErrNotFound
	// CleanupExpiredEmailTokens — ленивая чистка истёкших email_tokens батчами.
	CleanupExpiredEmailTokens(ctx context.Context) error
}

// RefreshStore — ротация refresh-токенов. Сырой токен известен только
// хранилищу и получившей его стороне; в БД — hash. Ротация и детект reuse
// выполняются атомарно в одной транзакции: повторное использование
// ротированного токена после grace-окна отзывает всю семью (ErrTokenReuse).
type RefreshStore interface {
	// CreateRefreshFamily создаёт новую семью (один логин) и выдаёт первый токен.
	CreateRefreshFamily(ctx context.Context, userID int64, ttl time.Duration) (familyID, token string, err error)
	// RotateRefreshToken атомарно гасит старый токен (grace) и выдаёт новый.
	// ErrTokenReuse => семья отозвана; ErrNotFound/ErrTokenExpired иначе.
	RotateRefreshToken(ctx context.Context, oldToken string, ttl, grace time.Duration) (newToken string, userID int64, err error)
	// RevokeRefreshToken гасит один токен (logout).
	RevokeRefreshToken(ctx context.Context, token string) error
	// RevokeUserRefreshTokens отзывает все активные семьи пользователя
	// (смена/сброс пароля, soft delete).
	RevokeUserRefreshTokens(ctx context.Context, userID int64) error
	// RevokeRefreshFamily отзывает все активные токены одной семьи
	// (этап 5: reuse auth code => отзыв выданной семьи). Идемпотентно:
	// неизвестная/полностью отозванная семья — не ошибка.
	RevokeRefreshFamily(ctx context.Context, familyID string) error
	// CleanupExpired — ленивая чистка: удаляет только expires_at <= now.
	// Отозванные до expires_at не удаляются (детект reuse).
	CleanupExpired(ctx context.Context) error
}

// OIDCRuntimeKind — вид персистентной runtime-строки OP-адаптера (этап 6).
type OIDCRuntimeKind string

const (
	// RuntimeAuthRequest — pending-авторизация (снимок oidc.AuthRequest,
	// subject/done/amr/auth_time; БЕЗ результата логина — сырые токены
	// в payload не попадают никогда).
	RuntimeAuthRequest OIDCRuntimeKind = "auth_request"
	// RuntimeRefreshMeta — метаданные выданного OIDC refresh-токена
	// (client/scope/audience/amr/auth_time/family; сырой токен НЕ хранится,
	// ключ строки — hex(hash(token))).
	RuntimeRefreshMeta OIDCRuntimeKind = "refresh_meta"
	// RuntimeAccessMeta — метаданные access-токена (jti → subject/client/
	// scopes/audience/expiry; JWT stateless, строка нужна только для
	// userinfo/introspection/revoke).
	RuntimeAccessMeta OIDCRuntimeKind = "access_meta"
	// RuntimeUsedCode — tombstone погашенного auth-кода: повторное
	// предъявление кода = reuse => отзыв refresh-семьи.
	RuntimeUsedCode OIDCRuntimeKind = "used_code"
)

// NewRuntimeState — данные для SaveRuntimeState.
type NewRuntimeState struct {
	Kind      OIDCRuntimeKind
	Key       string // request_id / hex(hash) / jti
	Subject   string // пусто => NULL
	FamilyID  string // пусто => NULL
	Payload   []byte // JSON без секретов
	ExpiresAt time.Time
}

// RuntimeState — строка auth.oidc_runtime_states.
type RuntimeState struct {
	Kind      OIDCRuntimeKind `column:"kind"`
	Key       string          `column:"state_key"`
	Subject   *string         `column:"subject"`
	FamilyID  *string         `column:"family_id"`
	Payload   []byte          `column:"payload"`
	ExpiresAt time.Time       `column:"expires_at"`
}

// OIDCRuntimeStore — персистентное runtime-состояние OP-адаптера oidc
// (этап 6, фикс medium-отклонения stage 5): pending auth-requests, меты
// refresh/access-токенов и tombstones использованных кодов переживают
// рестарт процесса. Идемпотентные upsert/delete по (kind, key); payload —
// JSON без секретов (сырые токены/коды в БД не попадают).
type OIDCRuntimeStore interface {
	// SaveRuntimeState upsert-ит строку (kind, key); ErrNotFound не бывает.
	SaveRuntimeState(ctx context.Context, s NewRuntimeState) error
	// RuntimeState возвращает строку; ErrNotFound, если нет/истекла.
	RuntimeState(ctx context.Context, kind OIDCRuntimeKind, key string) (RuntimeState, error)
	// DeleteRuntimeState — идемпотентное удаление (kind, key).
	DeleteRuntimeState(ctx context.Context, kind OIDCRuntimeKind, key string) error
	// DeleteRuntimeStateBySubject удаляет все строки вида с subject
	// (TerminateSession). Ноль строк — не ошибка.
	DeleteRuntimeStateBySubject(ctx context.Context, kind OIDCRuntimeKind, subject string) error
	// DeleteRuntimeStateByFamily удаляет все refresh_meta строки семьи
	// (отзыв семьи). Ноль строк — не ошибка.
	DeleteRuntimeStateByFamily(ctx context.Context, familyID string) error
}

// TotpStore — серверный TOTP-стейт: атомарный счётчик неудач/блокировка,
// anti-replay по последнему шагу, установка секрета и активация.
type TotpStore interface {
	// RegisterTOTPFailure инкрементирует счётчик; при достижении maxAttempts
	// блокирует до now+lockout. Счётчик не растёт, пока действует блокировка.
	RegisterTOTPFailure(ctx context.Context, userID int64, maxAttempts int, lockout time.Duration) (locked bool, err error)
	ClearTOTPFailures(ctx context.Context, userID int64) error
	// UpdateTOTPLastTimestep продвигает последний использованный шаг;
	// ErrTOTPReplay, если timestep не больше текущего или userID не найден
	// (единый атомарный UPDATE без лишнего SELECT).
	UpdateTOTPLastTimestep(ctx context.Context, userID int64, timestep int64) error
	SetTOTPSecret(ctx context.Context, userID int64, secretEnc []byte) error
	EnableTOTP(ctx context.Context, userID int64) error
	// SetBackupCodeHashes атомарно заменяет весь набор резервных кодов
	// пользователя: старые строки удаляются, новые хэши вставляются
	// (добавлено на этапе 4: вставки резервных кодов в этапах 2-3 не было —
	// только ConsumeBackupCode в EphemeralStore).
	SetBackupCodeHashes(ctx context.Context, userID int64, hashes [][]byte) error
}

// FederatedIdentity — привязанная внешняя учётная запись пользователя.
type FederatedIdentity struct {
	Provider  string    `column:"provider"`
	Subject   string    `column:"subject"`
	CreatedAt time.Time `column:"created_at"`
}

// FederatedIdentityStore — привязка внешних (provider, subject) к локальным пользователям.
type FederatedIdentityStore interface {
	// UserByFederatedIdentity возвращает локального пользователя,
	// привязанного к (provider, subject); ErrNotFound, если привязки нет.
	UserByFederatedIdentity(ctx context.Context, provider, subject string) (User, error)
	// LinkFederatedIdentity привязывает (provider, subject) к userID.
	// Повторная привязка той же пары к тому же пользователю — успех;
	// к другому — ErrConflict.
	LinkFederatedIdentity(ctx context.Context, userID int64, provider, subject string) error
}

// FederatedIdentityLister — опциональный интерфейс перечисления привязанных
// внешних учётных записей активного пользователя (профиль и управление
// привязками); отделён от FederatedIdentityStore, чтобы не ломать существующие
// реализации.
type FederatedIdentityLister interface {
	FederatedIdentitiesByUser(ctx context.Context, userID int64) ([]FederatedIdentity, error)
}

// SessionToucher — обновление last_seen_at (idle-таймаут) и одиночный отзыв сессии.
type SessionToucher interface {
	TouchSessionLastSeen(ctx context.Context, tokenHash []byte, now time.Time) error
	RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error
}

// SessionCleaner — ленивая чистка истёкших stateful-сессий батчами.
type SessionCleaner interface {
	CleanupExpiredSessions(ctx context.Context) error
}

// RuntimeCleaner — ленивая чистка истёкших runtime-строк OP-адаптера.
type RuntimeCleaner interface {
	CleanupRuntimeStates(ctx context.Context) error
}

// PasswordResetter — транзакционный сброс пароля по одноразовому email-токену:
// погашение токена, обновление password_hash, email_verified=true, отзыв сессий
// и refresh-токенов пользователя в одной транзакции.
type PasswordResetter interface {
	ResetPassword(ctx context.Context, token, passwordHash string) (userID int64, err error)
}

// UnverifiedAccountClaimer атомарно в одной транзакции переводит
// неподтверждённый локальный аккаунт под контроль доверенного внешнего
// провайдера: заменяет password_hash, сбрасывает TOTP и резервные коды,
// отзывает сессии, refresh-семьи и email-токены, привязывает
// (provider, subject) и выставляет email_verified=true.
// Если аккаунт уже подтверждён (email_verified=true) или удалён/отсутствует,
// возвращает ErrNotFound без изменения данных пользователя.
type UnverifiedAccountClaimer interface {
	ClaimUnverifiedAccount(ctx context.Context, userID int64, passwordHash, provider, subject string) error
}

// VerifiedEmailSetter задаёт подтверждённый email аккаунту без email
// (email_normalized IS NULL) при self-service привязке доверенного провайдера.
// При конфликте уникальности возвращает ErrEmailExists; если email уже задан
// или пользователь удалён — ErrNotFound.
type VerifiedEmailSetter interface {
	SetUserVerifiedEmail(ctx context.Context, userID int64, emailNormalized string) error
}

// TOTPDisabler атомарно в одной транзакции отключает TOTP пользователя
// (totp_enabled=false, очищает секрет/счётчики/lockout) и удаляет все его
// резервные коды.
type TOTPDisabler interface {
	DisableTOTP(ctx context.Context, userID int64) error
}
