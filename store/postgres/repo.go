// Методы DB: реализация интерфейсов store поверх juice-мапперов.
// Каждая операция — с таймаутом; многошаговые — в транзакции.
package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-juicedev/juice"

	"github.com/mastererik/goauth/store"
)

// randomToken выдаёт непрозрачный токен: tokenEntropy байт энтропии
// в base64url. Наружу отдаётся только он; в БД — HashToken(token).
func randomToken() (string, error) {
	b := make([]byte, tokenEntropy)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("postgres: entropy source: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// exec запускает statement без строк и проверяет затронутые строки.
func (db *DB) exec(ctx context.Context, m juice.Manager, id string, param any) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	res, err := juice.ExecContext(ctx, m, id, param)
	if err != nil {
		return mapErr(err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// query выполняет statement и возвращает одну запись T.
func query[T any](ctx context.Context, m juice.Manager, id string, param any) (T, error) {
	var zero T
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	v, err := juice.QueryContext[T](ctx, m, id, param)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return zero, store.ErrNotFound
		}
		return zero, mapErr(err)
	}
	return v, nil
}

// --- UserStore ---------------------------------------------------------------

// CreateUser вставляет пользователя; sub генерируется здесь, если
// u.Sub не задан (SubjectAsLocalSub передаёт sub upstream-провайдера).
func (db *DB) CreateUser(ctx context.Context, u store.NewUser) (store.User, error) {
	sub := u.Sub
	if sub == "" {
		var err error
		if sub, err = randomToken(); err != nil {
			return store.User{}, err
		}
	}
	var passwordHash *string
	if u.PasswordHash != "" {
		passwordHash = &u.PasswordHash
	}
	param := struct {
		Sub             string
		EmailNormalized *string
		PasswordHash    *string
	}{Sub: sub, PasswordHash: passwordHash}
	// Пустой email => NULL (аккаунт без email, например Telegram); пустая
	// строка нарушила бы partial unique index для второго такого аккаунта.
	if u.EmailNormalized != "" {
		param.EmailNormalized = &u.EmailNormalized
	}
	user, err := query[store.User](ctx, db.engine, stCreateUser, param)
	if err != nil {
		return store.User{}, fmt.Errorf("postgres: create user: %w", err)
	}
	return user, nil
}

// UserByEmail — активный (не удалённый) пользователь по email.
func (db *DB) UserByEmail(ctx context.Context, email string) (store.User, error) {
	user, err := query[store.User](ctx, db.engine, stUserByEmail, struct{ Email string }{email})
	if err != nil {
		return store.User{}, fmt.Errorf("postgres: user by email: %w", err)
	}
	return user, nil
}

// UserBySub — пользователь по sub (включая удалённых — для истории токенов).
func (db *DB) UserBySub(ctx context.Context, sub string) (store.User, error) {
	user, err := query[store.User](ctx, db.engine, stUserBySub, struct{ Sub string }{sub})
	if err != nil {
		return store.User{}, fmt.Errorf("postgres: user by sub: %w", err)
	}
	return user, nil
}

// UserByID — активный (не удалённый) пользователь по внутреннему id
// (этап 5: sub по user_id из ротации refresh).
func (db *DB) UserByID(ctx context.Context, userID int64) (store.User, error) {
	user, err := query[store.User](ctx, db.engine, stUserById, struct{ ID int64 }{userID})
	if err != nil {
		return store.User{}, fmt.Errorf("postgres: user by id: %w", err)
	}
	return user, nil
}

// SetEmailVerified подтверждает email.
func (db *DB) SetEmailVerified(ctx context.Context, userID int64) error {
	if err := db.exec(ctx, db.engine, stSetEmailVerified, struct{ ID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: set email verified: %w", err)
	}
	return nil
}

// SetUserVerifiedEmail задаёт подтверждённый email аккаунту без email
// (email_normalized IS NULL).
func (db *DB) SetUserVerifiedEmail(ctx context.Context, userID int64, emailNormalized string) error {
	param := struct {
		ID    int64
		Email string
	}{ID: userID, Email: emailNormalized}
	if err := db.exec(ctx, db.engine, stSetUserVerifiedEmail, param); err != nil {
		return fmt.Errorf("postgres: set user verified email: %w", err)
	}
	return nil
}

// ClaimUnverifiedAccount атомарно в одной транзакции забирает
// неподтверждённый локальный аккаунт под контроль доверенного внешнего
// провайдера: заменяет password_hash, сбрасывает TOTP и резервные коды,
// отзывает email-токены, сессии и refresh-семьи, привязывает (provider, subject)
// и помечает email подтверждённым. Если к моменту захвата email уже
// подтверждён (email_verified=TRUE) или пользователь удалён, возвращает
// store.ErrNotFound без изменения аккаунта.
func (db *DB) ClaimUnverifiedAccount(ctx context.Context, userID int64, passwordHash, provider, subject string) error {
	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return fmt.Errorf("postgres: begin claim unverified account: %w", mapErr(err))
	}
	defer func() { _ = tx.Rollback() }() // после Commit ошибка rollback игнорируется

	if err := db.exec(ctx, tx, stClaimUnverifiedUser, struct {
		ID           int64
		PasswordHash *string
	}{userID, &passwordHash}); err != nil {
		return fmt.Errorf("postgres: claim unverified user: %w", err)
	}
	for _, step := range []string{
		stBackupCodeDeleteByUser,
		stEmailTokenRevokeByUser,
		stSessionDeleteByUser,
		stRefreshRevokeByUser,
	} {
		ctxStep, cancel := withTimeout(ctx)
		_, err := juice.ExecContext(ctxStep, tx, step, struct{ UserID int64 }{userID})
		cancel()
		if err != nil {
			return fmt.Errorf("postgres: claim unverified %s: %w", step, mapErr(err))
		}
	}
	ctxLink, cancelLink := withTimeout(ctx)
	res, err := juice.ExecContext(ctxLink, tx, stFederatedLink, struct {
		UserID   int64
		Provider string
		Subject  string
	}{userID, provider, subject})
	cancelLink()
	if err != nil {
		return fmt.Errorf("postgres: claim unverified link: %w", mapErr(err))
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		return fmt.Errorf("postgres: claim unverified link: %w", store.ErrConflict)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("postgres: commit claim unverified account: %w", mapErr(err))
	}
	return nil
}

// UpdatePasswordHash обновляет PHC-хэш пароля.
func (db *DB) UpdatePasswordHash(ctx context.Context, userID int64, phc string) error {
	param := struct {
		ID           int64
		PasswordHash *string
	}{userID, &phc}
	if err := db.exec(ctx, db.engine, stUpdatePasswordHash, param); err != nil {
		return fmt.Errorf("postgres: update password hash: %w", err)
	}
	return nil
}

// SoftDeleteUser помечает пользователя удалённым и в той же транзакции
// отзывает его сессии, refresh-семьи и email-токены.
// Идемпотентен: при отсутствующем или уже удалённом userID возвращает nil.
func (db *DB) SoftDeleteUser(ctx context.Context, userID int64) error {
	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return fmt.Errorf("postgres: begin soft delete: %w", mapErr(err))
	}
	defer func() { _ = tx.Rollback() }() // после Commit ошибка rollback игнорируется

	steps := []struct {
		id    string
		param any
	}{
		{stSoftDeleteUser, struct{ UserID int64 }{userID}},
		{stSessionDeleteByUser, struct{ UserID int64 }{userID}},
		{stRefreshRevokeByUser, struct{ UserID int64 }{userID}},
		{stEmailTokenRevokeByUser, struct{ UserID int64 }{userID}},
	}
	for _, s := range steps {
		// Шаги по определению меняют состояние; ноль строк допустим
		// (сущностей или активного пользователя может не быть), поэтому ErrNotFound здесь не ошибка.
		ctxStep, cancel := withTimeout(ctx)
		_, err := juice.ExecContext(ctxStep, tx, s.id, s.param)
		cancel()
		if err != nil {
			return fmt.Errorf("postgres: soft delete step %s: %w", s.id, mapErr(err))
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("postgres: commit soft delete: %w", mapErr(err))
	}
	return nil
}

// ResetPassword атомарно в одной транзакции гасит одноразовый токен сброса
// пароля, обновляет password_hash, выставляет email_verified=true и отзывает
// все сессии и refresh-токены пользователя.
func (db *DB) ResetPassword(ctx context.Context, token, passwordHash string) (int64, error) {
	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return 0, fmt.Errorf("postgres: begin reset password: %w", mapErr(err))
	}
	defer func() { _ = tx.Rollback() }() // после Commit ошибка rollback игнорируется

	ctxConsume, cancel := withTimeout(ctx)
	userID, err := juice.QueryContext[int64](ctxConsume, tx, stEmailTokenConsume, struct {
		TokenHash []byte
		Kind      store.EmailTokenKind
	}{
		TokenHash: store.HashToken(token),
		Kind:      store.KindPasswordReset,
	})
	cancel()
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("postgres: reset password token: %w", store.ErrNotFound)
		}
		return 0, fmt.Errorf("postgres: reset password token: %w", mapErr(err))
	}

	if err := db.exec(ctx, tx, stUpdatePasswordHash, struct {
		ID           int64
		PasswordHash *string
	}{userID, &passwordHash}); err != nil {
		return 0, fmt.Errorf("postgres: reset password hash: %w", err)
	}
	if err := db.exec(ctx, tx, stSetEmailVerified, struct{ ID int64 }{userID}); err != nil {
		return 0, fmt.Errorf("postgres: reset password verify email: %w", err)
	}

	for _, id := range []string{stSessionDeleteByUser, stRefreshRevokeByUser} {
		ctxRev, cancel := withTimeout(ctx)
		_, err := juice.ExecContext(ctxRev, tx, id, struct{ UserID int64 }{userID})
		cancel()
		if err != nil {
			return 0, fmt.Errorf("postgres: reset password %s: %w", id, mapErr(err))
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("postgres: commit reset password: %w", mapErr(err))
	}
	return userID, nil
}

// --- ClientStore / KeyStore --------------------------------------------------

// clientRow — форма строки клиента для маппера: TEXT[]-колонки приходят
// как JSON-текст (см. clientByID в oidc_mapper.xml).
type clientRow struct {
	ClientID               string `column:"client_id"`
	RedirectURIs           string `column:"redirect_uris"`
	PostLogoutRedirectURIs string `column:"post_logout_redirect_uris"`
	ApplicationType        string `column:"application_type"`
}

// ClientByID — публичный OIDC-клиент.
func (db *DB) ClientByID(ctx context.Context, clientID string) (store.Client, error) {
	row, err := query[clientRow](ctx, db.engine, stClientByID, struct{ ClientID string }{clientID})
	if err != nil {
		return store.Client{}, fmt.Errorf("postgres: client by id: %w", err)
	}
	c := store.Client{
		ClientID:        row.ClientID,
		ApplicationType: row.ApplicationType,
	}
	if err := json.Unmarshal([]byte(row.RedirectURIs), &c.RedirectURIs); err != nil {
		return store.Client{}, fmt.Errorf("postgres: client redirect_uris: %w", err)
	}
	if err := json.Unmarshal([]byte(row.PostLogoutRedirectURIs), &c.PostLogoutRedirectURIs); err != nil {
		return store.Client{}, fmt.Errorf("postgres: client post_logout_redirect_uris: %w", err)
	}
	return c, nil
}

var _ store.ClientUpserter = (*DB)(nil)

// UpsertClient идемпотентно регистрирует или обновляет публичный OIDC-клиент
// в auth.clients.
func (db *DB) UpsertClient(ctx context.Context, c store.Client) error {
	if c.ClientID == "" || len(c.RedirectURIs) == 0 {
		return fmt.Errorf("postgres: upsert client: client_id and redirect_uris are required: %w", store.ErrInvalidInput)
	}
	for _, u := range c.RedirectURIs {
		if u == "" {
			return fmt.Errorf("postgres: upsert client: empty redirect_uri: %w", store.ErrInvalidInput)
		}
	}
	for _, u := range c.PostLogoutRedirectURIs {
		if u == "" {
			return fmt.Errorf("postgres: upsert client: empty post_logout_redirect_uri: %w", store.ErrInvalidInput)
		}
	}
	appType := c.ApplicationType
	if appType == "" {
		appType = "web"
	}
	if appType != "web" && appType != "native" {
		return fmt.Errorf("postgres: upsert client: invalid application_type %q: %w", appType, store.ErrInvalidInput)
	}
	postLogout := c.PostLogoutRedirectURIs
	if postLogout == nil {
		postLogout = []string{}
	}
	redirJSON, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("postgres: upsert client redirect_uris: %w", err)
	}
	postLogoutJSON, err := json.Marshal(postLogout)
	if err != nil {
		return fmt.Errorf("postgres: upsert client post_logout_redirect_uris: %w", err)
	}
	param := struct {
		ClientID                   string
		RedirectURIsJSON           string
		PostLogoutRedirectURIsJSON string
		ApplicationType            string
	}{
		ClientID:                   c.ClientID,
		RedirectURIsJSON:           string(redirJSON),
		PostLogoutRedirectURIsJSON: string(postLogoutJSON),
		ApplicationType:            appType,
	}
	if err := db.exec(ctx, db.engine, stClientUpsert, param); err != nil {
		return fmt.Errorf("postgres: upsert client: %w", err)
	}
	return nil
}

// ActiveSigningKey — единственный активный ключ подписи (partial unique).
func (db *DB) ActiveSigningKey(ctx context.Context) (store.SigningKey, error) {
	key, err := query[store.SigningKey](ctx, db.engine, stSigningKeyActive, nil)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return store.SigningKey{}, store.ErrNoActiveKey
		}
		return store.SigningKey{}, fmt.Errorf("postgres: active signing key: %w", err)
	}
	return key, nil
}

// SigningKeys — все валидные сейчас ключи (active+retired) для JWKS.
func (db *DB) SigningKeys(ctx context.Context) ([]store.SigningKey, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	keys, err := juice.QueryListContext[store.SigningKey](ctx, db.engine, stSigningKeys, nil)
	if err != nil {
		return nil, fmt.Errorf("postgres: signing keys: %w", mapErr(err))
	}
	return keys, nil
}

var _ store.SigningKeyRotator = (*DB)(nil)

func validateSigningKeyCandidate(candidate store.NewSigningKey) error {
	if candidate.KID == "" || candidate.Alg == "" || candidate.PublicKey == "" || len(candidate.PrivateKeyEnc) == 0 {
		return fmt.Errorf("candidate kid/alg/public/private are required: %w", store.ErrInvalidInput)
	}
	if candidate.NotBefore.IsZero() || candidate.ExpiresAt.IsZero() || !candidate.ExpiresAt.After(candidate.NotBefore) {
		return fmt.Errorf("candidate validity window is invalid: %w", store.ErrInvalidInput)
	}
	return nil
}

// EnsureActiveSigningKey: транзакция с pg_advisory_xact_lock (ключ —
// 918273645 в маппере) — параллельные первые старты сериализуются; второй
// видит уже созданный активный ключ и возвращает его, candidate
// игнорируется. Partial unique index на status='active' дополнительно
// страхует от гонок вне advisory-lock.
func (db *DB) EnsureActiveSigningKey(ctx context.Context, candidate store.NewSigningKey) (store.SigningKey, error) {
	if err := validateSigningKeyCandidate(candidate); err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: ensure signing key: %w", err)
	}
	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: begin ensure signing key: %w", mapErr(err))
	}
	defer func() { _ = tx.Rollback() }() // после Commit ошибка rollback игнорируется

	ctxLock, cancel := withTimeout(ctx)
	_, err := juice.QueryContext[bool](ctxLock, tx, stSigningKeyLock, nil)
	cancel()
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: signing key advisory lock: %w", mapErr(err))
	}

	// Переводим просроченные active-ключи в retired, чтобы partial unique
	// index uq_signing_keys_one_active не блокировал создание нового ключа.
	ctxRetire, cancel := withTimeout(ctx)
	_, err = juice.ExecContext(ctxRetire, tx, stSigningKeyRetireExpired, nil)
	cancel()
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: retire expired signing keys: %w", mapErr(err))
	}

	ctxSel, cancel := withTimeout(ctx)
	existing, err := juice.QueryContext[store.SigningKey](ctxSel, tx, stSigningKeyActive, nil)
	cancel()
	if err == nil {
		if err := tx.Commit(); err != nil {
			return store.SigningKey{}, fmt.Errorf("postgres: commit ensure signing key: %w", mapErr(err))
		}
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return store.SigningKey{}, fmt.Errorf("postgres: ensure signing key select: %w", mapErr(err))
	}

	candidate.Status = "active" // Ensure создаёт именно активный ключ
	ctxIns, cancel := withTimeout(ctx)
	created, err := juice.QueryContext[store.SigningKey](ctxIns, tx, stSigningKeyInsert, candidate)
	cancel()
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: ensure signing key insert: %w", mapErr(err))
	}
	if err := tx.Commit(); err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: commit ensure signing key: %w", mapErr(err))
	}
	return created, nil
}

// EnsureOrRotateSigningKey атомарно под pg_advisory_xact_lock обеспечивает
// наличие свежего активного ключа подписи: просроченные active-ключи
// переводятся в retired; если текущий активный ключ валиден дольше overlap,
// он возвращается без вызова generate; иначе текущий ключ переводится в
// retired в этой же транзакции, вызывается generate и вставляется новый
// активный ключ.
func (db *DB) EnsureOrRotateSigningKey(ctx context.Context, overlap time.Duration, generate func() (store.NewSigningKey, error)) (store.SigningKey, error) {
	if generate == nil {
		return store.SigningKey{}, fmt.Errorf("postgres: ensure/rotate signing key: generate callback is required: %w", store.ErrInvalidInput)
	}
	if overlap < 0 {
		return store.SigningKey{}, fmt.Errorf("postgres: ensure/rotate signing key: overlap must be >= 0: %w", store.ErrInvalidInput)
	}

	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: begin ensure/rotate signing key: %w", mapErr(err))
	}
	defer func() { _ = tx.Rollback() }() // после Commit ошибка rollback игнорируется

	ctxLock, cancel := withTimeout(ctx)
	_, err := juice.QueryContext[bool](ctxLock, tx, stSigningKeyLock, nil)
	cancel()
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: signing key advisory lock: %w", mapErr(err))
	}

	ctxRetireExp, cancel := withTimeout(ctx)
	_, err = juice.ExecContext(ctxRetireExp, tx, stSigningKeyRetireExpired, nil)
	cancel()
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: retire expired signing keys: %w", mapErr(err))
	}

	ctxSel, cancel := withTimeout(ctx)
	existing, err := juice.QueryContext[store.SigningKey](ctxSel, tx, stSigningKeyActive, nil)
	cancel()
	if err == nil {
		if existing.ExpiresAt.Sub(time.Now()) > overlap {
			if err := tx.Commit(); err != nil {
				return store.SigningKey{}, fmt.Errorf("postgres: commit ensure/rotate signing key: %w", mapErr(err))
			}
			return existing, nil
		}
		if err := db.exec(ctx, tx, stSigningKeyRetire, struct{ KID string }{existing.KID}); err != nil {
			return store.SigningKey{}, fmt.Errorf("postgres: retire signing key during rotation: %w", err)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return store.SigningKey{}, fmt.Errorf("postgres: ensure/rotate signing key select: %w", mapErr(err))
	}

	candidate, err := generate()
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: generate signing key candidate: %w", err)
	}
	if err := validateSigningKeyCandidate(candidate); err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: ensure/rotate signing key: %w", err)
	}

	candidate.Status = "active"
	ctxIns, cancel := withTimeout(ctx)
	created, err := juice.QueryContext[store.SigningKey](ctxIns, tx, stSigningKeyInsert, candidate)
	cancel()
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: ensure/rotate signing key insert: %w", mapErr(err))
	}
	if err := tx.Commit(); err != nil {
		return store.SigningKey{}, fmt.Errorf("postgres: commit ensure/rotate signing key: %w", mapErr(err))
	}
	return created, nil
}

// RetireSigningKey переводит активный ключ с указанным kid в статус 'retired'.
func (db *DB) RetireSigningKey(ctx context.Context, kid string) error {
	if err := db.exec(ctx, db.engine, stSigningKeyRetire, struct{ KID string }{kid}); err != nil {
		return fmt.Errorf("postgres: retire signing key: %w", err)
	}
	return nil
}

// --- SessionStore ------------------------------------------------------------

// CreateSession сохраняет сессию; в БД — только хэш id cookie.
func (db *DB) CreateSession(ctx context.Context, s store.NewSession) (store.Session, error) {
	sess, err := query[store.Session](ctx, db.engine, stSessionInsert, s)
	if err != nil {
		return store.Session{}, fmt.Errorf("postgres: create session: %w", err)
	}
	return sess, nil
}

// SessionByTokenHash возвращает живую сессию по хэшу cookie.
func (db *DB) SessionByTokenHash(ctx context.Context, hash []byte) (store.Session, error) {
	sess, err := query[store.Session](ctx, db.engine, stSessionByTokenHash, struct{ Hash []byte }{hash})
	if err != nil {
		return store.Session{}, fmt.Errorf("postgres: session by hash: %w", err)
	}
	return sess, nil
}

// RotateSession атомарно заменяет хэш id cookie.
func (db *DB) RotateSession(ctx context.Context, oldHash, newHash []byte) error {
	param := struct {
		OldHash []byte
		NewHash []byte
	}{oldHash, newHash}
	if err := db.exec(ctx, db.engine, stSessionRotate, param); err != nil {
		return fmt.Errorf("postgres: rotate session: %w", err)
	}
	return nil
}

var _ store.SessionCleaner = (*DB)(nil)

// RevokeUserSessions удаляет все сессии пользователя.
func (db *DB) RevokeUserSessions(ctx context.Context, userID int64) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(ctx, db.engine, stSessionDeleteByUser, struct{ UserID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: revoke user sessions: %w", mapErr(err))
	}
	return nil
}

// CleanupExpiredSessions — ленивая чистка истёкших сессий батчами ≤1000.
func (db *DB) CleanupExpiredSessions(ctx context.Context) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(ctx, db.engine, stSessionCleanup, nil); err != nil {
		return fmt.Errorf("postgres: cleanup expired sessions: %w", mapErr(err))
	}
	return nil
}

// --- EphemeralStore ----------------------------------------------------------

// SaveAuthCode сохраняет одноразовый код авторизации (TTL <= 60s).
func (db *DB) SaveAuthCode(ctx context.Context, c store.NewAuthCode) error {
	if _, err := query[int64](ctx, db.engine, stAuthCodeInsert, c); err != nil {
		return fmt.Errorf("postgres: save auth code: %w", err)
	}
	return nil
}

// ConsumeAuthCode атомарно гасит код: DELETE...RETURNING, параллельные
// потребители дают ровно один успех, остальные получают ErrNotFound.
func (db *DB) ConsumeAuthCode(ctx context.Context, codeHash []byte) (store.AuthCode, error) {
	code, err := query[store.AuthCode](ctx, db.engine, stAuthCodeConsume, struct{ CodeHash []byte }{codeHash})
	if err != nil {
		return store.AuthCode{}, fmt.Errorf("postgres: consume auth code: %w", err)
	}
	return code, nil
}

// SaveEphemeralState сохраняет state authorize-флоу.
func (db *DB) SaveEphemeralState(ctx context.Context, s store.NewEphemeralState) error {
	if _, err := query[int64](ctx, db.engine, stStateInsert, s); err != nil {
		return fmt.Errorf("postgres: save ephemeral state: %w", err)
	}
	return nil
}

// ConsumeEphemeralState атомарно гасит state (used_at IS NULL).
func (db *DB) ConsumeEphemeralState(ctx context.Context, stateHash []byte) (store.EphemeralState, error) {
	state, err := query[store.EphemeralState](ctx, db.engine, stStateConsume, struct{ Hash []byte }{stateHash})
	if err != nil {
		return store.EphemeralState{}, fmt.Errorf("postgres: consume ephemeral state: %w", err)
	}
	return state, nil
}

// ConsumeBackupCode гасит одноразовый резервный код TOTP.
func (db *DB) ConsumeBackupCode(ctx context.Context, userID int64, codeHash []byte) error {
	param := struct {
		UserID   int64
		CodeHash []byte
	}{userID, codeHash}
	if _, err := query[int64](ctx, db.engine, stBackupCodeConsume, param); err != nil {
		return fmt.Errorf("postgres: consume backup code: %w", err)
	}
	return nil
}

// --- EmailTokenStore ---------------------------------------------------------

// Issue выпускает одноразовый email-токен; возвращается сырой токен,
// в БД — только его хэш. TTL: подтверждение email — 24ч, сброс пароля — 1ч.
func (db *DB) Issue(ctx context.Context, userID int64, kind store.EmailTokenKind) (string, error) {
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	ttl := emailTokenResetTTL
	if kind == store.KindConfirmEmail {
		ttl = emailTokenConfirmTTL
	}
	param := struct {
		TokenHash  []byte
		Kind       store.EmailTokenKind
		UserID     int64
		TTLSeconds int
	}{
		TokenHash:  store.HashToken(token),
		Kind:       kind,
		UserID:     userID,
		TTLSeconds: int(ttl / time.Second),
	}
	if _, err := query[int64](ctx, db.engine, stEmailTokenInsert, param); err != nil {
		return "", fmt.Errorf("postgres: issue email token: %w", err)
	}
	return token, nil
}

// Consume гасит email-токен (одноразово, атомарно).
func (db *DB) Consume(ctx context.Context, kind store.EmailTokenKind, token string) (int64, error) {
	param := struct {
		TokenHash []byte
		Kind      store.EmailTokenKind
	}{
		TokenHash: store.HashToken(token),
		Kind:      kind,
	}
	userID, err := query[int64](ctx, db.engine, stEmailTokenConsume, param)
	if err != nil {
		return 0, fmt.Errorf("postgres: consume email token: %w", err)
	}
	return userID, nil
}

// CleanupExpiredEmailTokens — ленивая чистка истёкших email_tokens батчами ≤1000.
func (db *DB) CleanupExpiredEmailTokens(ctx context.Context) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(ctx, db.engine, stEmailTokenCleanup, nil); err != nil {
		return fmt.Errorf("postgres: cleanup expired email tokens: %w", mapErr(err))
	}
	return nil
}

// --- RefreshStore ------------------------------------------------------------

// CreateRefreshFamily создаёт новую семью и выдаёт первый токен.
func (db *DB) CreateRefreshFamily(ctx context.Context, userID int64, ttl time.Duration) (string, string, error) {
	familyID, err := randomToken()
	if err != nil {
		return "", "", err
	}
	token, err := randomToken()
	if err != nil {
		return "", "", err
	}
	param := struct {
		FamilyID   string
		UserID     int64
		TokenHash  []byte
		TTLSeconds int
	}{familyID, userID, store.HashToken(token), int(ttl / time.Second)}
	if _, err := query[int64](ctx, db.engine, stRefreshInsert, param); err != nil {
		return "", "", fmt.Errorf("postgres: create refresh family: %w", err)
	}
	return familyID, token, nil
}

// RotateRefreshToken атомарно (одна транзакция):
//   - строка старого токена блокируется FOR UPDATE;
//   - истёкший → ErrTokenExpired; отозванный/ротированный после grace →
//     отзыв семьи и ErrTokenReuse;
//   - иначе выдаётся новый токен, старый помечается replaced с grace-окном.
func (db *DB) RotateRefreshToken(ctx context.Context, oldToken string, ttl, grace time.Duration) (string, int64, error) {
	oldHash := store.HashToken(oldToken)

	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return "", 0, fmt.Errorf("postgres: begin rotate: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // после Commit ошибка rollback игнорируется

	ctxLock, cancel := withTimeout(ctx)
	old, err := juice.QueryContext[store.RefreshToken](ctxLock, tx, stRefreshByHashLock, struct{ Hash []byte }{oldHash})
	cancel()
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", 0, fmt.Errorf("postgres: rotate: %w", store.ErrNotFound)
		}
		return "", 0, fmt.Errorf("postgres: rotate lock: %w", mapErr(err))
	}
	if old.ExpiresAt.Before(time.Now()) {
		return "", 0, store.ErrTokenExpired
	}
	if old.RevokedAt != nil {
		// Reuse отозванного токена: отзываем семью целиком и фиксируем
		// это коммитом — иначе откат транзакции отменит и отзыв семьи
		// (grace-сиблинги не должны остаться активными после replay).
		if err := revokeFamily(ctx, tx, old.FamilyID); err != nil {
			return "", 0, err
		}
		if err := tx.Commit(); err != nil {
			return "", 0, fmt.Errorf("postgres: commit family revoke: %w", err)
		}
		return "", 0, store.ErrTokenReuse
	}
	if old.ReplacedByID != nil && (old.GraceUntil == nil || time.Now().After(*old.GraceUntil)) {
		// Reuse после grace: отзываем семью целиком и фиксируем это
		// коммитом — иначе откат транзакции отменит и отзыв семьи.
		if err := revokeFamily(ctx, tx, old.FamilyID); err != nil {
			return "", 0, err
		}
		if err := tx.Commit(); err != nil {
			return "", 0, fmt.Errorf("postgres: commit family revoke: %w", err)
		}
		return "", 0, store.ErrTokenReuse
	}

	newToken, err := randomToken()
	if err != nil {
		return "", 0, err
	}
	ctxIns, cancel := withTimeout(ctx)
	newID, err := juice.QueryContext[int64](ctxIns, tx, stRefreshInsert, struct {
		FamilyID   string
		UserID     int64
		TokenHash  []byte
		TTLSeconds int
	}{old.FamilyID, old.UserID, store.HashToken(newToken), int(ttl / time.Second)})
	cancel()
	if err != nil {
		return "", 0, fmt.Errorf("postgres: rotate insert: %w", mapErr(err))
	}

	ctxRep, cancel := withTimeout(ctx)
	_, err = juice.ExecContext(ctxRep, tx, stRefreshMarkReplaced, struct {
		ID           int64
		NewID        int64
		GraceSeconds int
	}{old.ID, newID, int(grace / time.Second)})
	cancel()
	if err != nil {
		return "", 0, fmt.Errorf("postgres: rotate mark replaced: %w", mapErr(err))
	}

	if err := tx.Commit(); err != nil {
		return "", 0, fmt.Errorf("postgres: commit rotate: %w", err)
	}
	return newToken, old.UserID, nil
}

// revokeFamily отзывает все активные токены семьи внутри транзакции tx.
func revokeFamily(ctx context.Context, tx *juice.BasicTxManager, familyID string) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(ctx, tx, stRefreshRevokeFamily, struct{ FamilyID string }{familyID}); err != nil {
		return fmt.Errorf("postgres: revoke family: %w", mapErr(err))
	}
	return nil
}

// RevokeRefreshToken гасит один refresh-токен (logout).
func (db *DB) RevokeRefreshToken(ctx context.Context, token string) error {
	param := struct{ Hash []byte }{store.HashToken(token)}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	_, err := juice.ExecContext(ctx, db.engine, stRefreshRevokeByHash, param)
	if err != nil {
		return fmt.Errorf("postgres: revoke refresh token: %w", mapErr(err))
	}
	return nil
}

// RevokeUserRefreshTokens отзывает все активные семьи пользователя.
func (db *DB) RevokeUserRefreshTokens(ctx context.Context, userID int64) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(ctx, db.engine, stRefreshRevokeByUser, struct{ UserID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: revoke user refresh tokens: %w", mapErr(err))
	}
	return nil
}

// RevokeRefreshFamily отзывает все активные токены одной семьи
// (этап 5: reuse auth code). Идемпотентно: ноль затронутых строк — не ошибка.
func (db *DB) RevokeRefreshFamily(ctx context.Context, familyID string) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(ctx, db.engine, stRefreshRevokeFamily, struct{ FamilyID string }{familyID}); err != nil {
		return fmt.Errorf("postgres: revoke refresh family: %w", mapErr(err))
	}
	return nil
}

// CleanupExpired — ленивая чистка истёкших refresh-токенов, oauth_codes и
// oauth_ephemeral_states; отозванные refresh-токены удаляются только по
// expires_at (детект reuse).
func (db *DB) CleanupExpired(ctx context.Context) error {
	for _, id := range []string{stRefreshCleanup, stAuthCodeCleanup, stStateCleanup} {
		ctxStep, cancel := withTimeout(ctx)
		_, err := juice.ExecContext(ctxStep, db.engine, id, nil)
		cancel()
		if err != nil {
			return fmt.Errorf("postgres: cleanup expired (%s): %w", id, mapErr(err))
		}
	}
	return nil
}

// --- TotpStore ---------------------------------------------------------------

// RegisterTOTPFailure атомарно инкрементирует счётчик неудач и, при
// достижении лимита, блокирует TOTP до now+lockout.
func (db *DB) RegisterTOTPFailure(ctx context.Context, userID int64, maxAttempts int, lockout time.Duration) (bool, error) {
	param := struct {
		UserID         int64
		MaxAttempts    int
		LockoutSeconds int
	}{userID, maxAttempts, int(lockout / time.Second)}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	row, err := juice.QueryContext[struct {
		FailedAttempts int        `column:"totp_failed_attempts"`
		LockedUntil    *time.Time `column:"totp_locked_until"`
	}](ctx, db.engine, stTOTPRegisterFailure, param)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("postgres: totp failure: %w", store.ErrNotFound)
		}
		return false, fmt.Errorf("postgres: totp failure: %w", mapErr(err))
	}
	locked := row.LockedUntil != nil && row.LockedUntil.After(time.Now())
	return locked, nil
}

// ClearTOTPFailures сбрасывает счётчик и блокировку после успеха.
func (db *DB) ClearTOTPFailures(ctx context.Context, userID int64) error {
	if err := db.exec(ctx, db.engine, stTOTPClearFailures, struct{ UserID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: totp clear failures: %w", err)
	}
	return nil
}

// UpdateTOTPLastTimestep продвигает шаг (anti-replay).
// Единый атомарный UPDATE без лишнего SELECT: sql.ErrNoRows (как при replay,
// так и при отсутствующем userID) маппится в store.ErrTOTPReplay.
func (db *DB) UpdateTOTPLastTimestep(ctx context.Context, userID int64, timestep int64) error {
	param := struct {
		UserID   int64
		Timestep int64
	}{userID, timestep}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	_, err := juice.QueryContext[int64](ctx, db.engine, stTOTPUpdateTimestep, param)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrTOTPReplay
		}
		return fmt.Errorf("postgres: totp update timestep: %w", mapErr(err))
	}
	return nil
}

// SetTOTPSecret сохраняет зашифрованный секрет TOTP (AES-GCM конверт).
func (db *DB) SetTOTPSecret(ctx context.Context, userID int64, secretEnc []byte) error {
	param := struct {
		UserID    int64
		SecretEnc []byte
	}{userID, secretEnc}
	if err := db.exec(ctx, db.engine, stTOTPSetSecret, param); err != nil {
		return fmt.Errorf("postgres: totp set secret: %w", err)
	}
	return nil
}

// EnableTOTP активирует TOTP (после подтверждающего кода).
func (db *DB) EnableTOTP(ctx context.Context, userID int64) error {
	if err := db.exec(ctx, db.engine, stTOTPEnable, struct{ UserID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: totp enable: %w", err)
	}
	return nil
}

// DisableTOTP атомарно отключает TOTP пользователя и удаляет его резервные коды.
func (db *DB) DisableTOTP(ctx context.Context, userID int64) error {
	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return fmt.Errorf("postgres: begin disable totp: %w", mapErr(err))
	}
	defer func() { _ = tx.Rollback() }() // после Commit ошибка rollback игнорируется

	if err := db.exec(ctx, tx, stTOTPDisable, struct{ UserID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: disable totp: %w", err)
	}
	ctxDel, cancel := withTimeout(ctx)
	_, err := juice.ExecContext(ctxDel, tx, stBackupCodeDeleteByUser, struct{ UserID int64 }{userID})
	cancel()
	if err != nil {
		return fmt.Errorf("postgres: disable totp delete backup codes: %w", mapErr(err))
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("postgres: commit disable totp: %w", mapErr(err))
	}
	return nil
}

// SetBackupCodeHashes атомарно заменяет весь набор резервных кодов
// пользователя в одной транзакции: старые строки удаляются, новые хэши
// вставляются. Пустой набор означает просто очистку.
func (db *DB) SetBackupCodeHashes(ctx context.Context, userID int64, hashes [][]byte) error {
	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return fmt.Errorf("postgres: begin set backup codes: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // после Commit ошибка rollback игнорируется

	ctxDel, cancel := withTimeout(ctx)
	_, err := juice.ExecContext(ctxDel, tx, stBackupCodeDeleteByUser, struct{ UserID int64 }{userID})
	cancel()
	if err != nil {
		return fmt.Errorf("postgres: delete backup codes: %w", mapErr(err))
	}
	for _, h := range hashes {
		ctxIns, cancel := withTimeout(ctx)
		_, err := juice.QueryContext[int64](ctxIns, tx, stBackupCodeInsert, struct {
			UserID   int64
			CodeHash []byte
		}{userID, h})
		cancel()
		if err != nil {
			return fmt.Errorf("postgres: insert backup code: %w", mapErr(err))
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("postgres: commit set backup codes: %w", err)
	}
	return nil
}

// --- FederatedIdentityLister -------------------------------------------------

const stFederatedListByUser = "goauth.runtime.federatedIdentitiesByUser"

var _ store.FederatedIdentityLister = (*DB)(nil)

// FederatedIdentitiesByUser возвращает привязанные внешние идентичности
// активного (не удалённого) пользователя.
func (db *DB) FederatedIdentitiesByUser(ctx context.Context, userID int64) ([]store.FederatedIdentity, error) {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	rows, err := juice.QueryListContext[store.FederatedIdentity](ctx, db.engine, stFederatedListByUser, struct{ UserID int64 }{userID})
	if err != nil {
		return nil, fmt.Errorf("postgres: federated identities by user: %w", mapErr(err))
	}
	if rows == nil {
		return []store.FederatedIdentity{}, nil
	}
	return rows, nil
}
