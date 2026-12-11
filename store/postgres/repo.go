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

	"goauth/store"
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
	res, err := juice.ExecContext(juice.ContextWithManager(ctx, m), id, param)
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
	v, err := juice.QueryContext[T](juice.ContextWithManager(ctx, m), id, param)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return zero, store.ErrNotFound
		}
		return zero, mapErr(err)
	}
	return v, nil
}

// --- UserStore ---------------------------------------------------------------

// CreateUser вставляет пользователя; sub генерируется здесь.
func (db *DB) CreateUser(ctx context.Context, u store.NewUser) (store.User, error) {
	sub, err := randomToken()
	if err != nil {
		return store.User{}, err
	}
	param := struct {
		Sub             string
		EmailNormalized *string
		PasswordHash    *string
	}{Sub: sub, EmailNormalized: &u.EmailNormalized, PasswordHash: &u.PasswordHash}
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

// SetEmailVerified подтверждает email.
func (db *DB) SetEmailVerified(ctx context.Context, userID int64) error {
	if err := db.exec(ctx, db.engine, stSetEmailVerified, struct{ ID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: set email verified: %w", err)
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
func (db *DB) SoftDeleteUser(ctx context.Context, userID int64) error {
	tx := db.engine.ContextTx(ctx, nil)
	if err := tx.Begin(); err != nil {
		return fmt.Errorf("postgres: begin soft delete: %w", err)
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
		// (сущностей может не быть), поэтому ErrNotFound здесь не ошибка.
		ctx, cancel := withTimeout(ctx)
		_, err := juice.ExecContext(juice.ContextWithManager(ctx, tx), s.id, s.param)
		cancel()
		if err != nil {
			return fmt.Errorf("postgres: soft delete step %s: %w", s.id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("postgres: commit soft delete: %w", err)
	}
	return nil
}

// --- ClientStore / KeyStore --------------------------------------------------

// clientRow — форма строки клиента для маппера: TEXT[]-колонки приходят
// как JSON-текст (см. clientByID в oidc_mapper.xml).
type clientRow struct {
	ClientID               string `column:"client_id"`
	RedirectURIs           string `column:"redirect_uris"`
	PostLogoutRedirectURIs string `column:"post_logout_redirect_uris"`
}

// ClientByID — публичный OIDC-клиент.
func (db *DB) ClientByID(ctx context.Context, clientID string) (store.Client, error) {
	row, err := query[clientRow](ctx, db.engine, stClientByID, struct{ ClientID string }{clientID})
	if err != nil {
		return store.Client{}, fmt.Errorf("postgres: client by id: %w", err)
	}
	c := store.Client{ClientID: row.ClientID}
	if err := json.Unmarshal([]byte(row.RedirectURIs), &c.RedirectURIs); err != nil {
		return store.Client{}, fmt.Errorf("postgres: client redirect_uris: %w", err)
	}
	if err := json.Unmarshal([]byte(row.PostLogoutRedirectURIs), &c.PostLogoutRedirectURIs); err != nil {
		return store.Client{}, fmt.Errorf("postgres: client post_logout_redirect_uris: %w", err)
	}
	return c, nil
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

// RevokeUserSessions удаляет все сессии пользователя.
func (db *DB) RevokeUserSessions(ctx context.Context, userID int64) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stSessionDeleteByUser, struct{ UserID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: revoke user sessions: %w", mapErr(err))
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
	old, err := juice.QueryContext[store.RefreshToken](juice.ContextWithManager(ctxLock, tx), stRefreshByHashLock, struct{ Hash []byte }{oldHash})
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
	newID, err := juice.QueryContext[int64](juice.ContextWithManager(ctxIns, tx), stRefreshInsert, struct {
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
	_, err = juice.ExecContext(juice.ContextWithManager(ctxRep, tx), stRefreshMarkReplaced, struct {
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
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, tx), stRefreshRevokeFamily, struct{ FamilyID string }{familyID}); err != nil {
		return fmt.Errorf("postgres: revoke family: %w", mapErr(err))
	}
	return nil
}

// RevokeRefreshToken гасит один refresh-токен (logout).
func (db *DB) RevokeRefreshToken(ctx context.Context, token string) error {
	param := struct{ Hash []byte }{store.HashToken(token)}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	_, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stRefreshRevokeByHash, param)
	if err != nil {
		return fmt.Errorf("postgres: revoke refresh token: %w", mapErr(err))
	}
	return nil
}

// RevokeUserRefreshTokens отзывает все активные семьи пользователя.
func (db *DB) RevokeUserRefreshTokens(ctx context.Context, userID int64) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stRefreshRevokeByUser, struct{ UserID int64 }{userID}); err != nil {
		return fmt.Errorf("postgres: revoke user refresh tokens: %w", mapErr(err))
	}
	return nil
}

// CleanupExpired — ленивая чистка истёкших refresh-токенов; отозванные
// строки удаляются тоже только по expires_at (детект reuse).
func (db *DB) CleanupExpired(ctx context.Context) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stRefreshCleanup, nil); err != nil {
		return fmt.Errorf("postgres: cleanup expired: %w", mapErr(err))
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
	}](juice.ContextWithManager(ctx, db.engine), stTOTPRegisterFailure, param)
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
func (db *DB) UpdateTOTPLastTimestep(ctx context.Context, userID int64, timestep int64) error {
	param := struct {
		UserID   int64
		Timestep int64
	}{userID, timestep}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	_, err := juice.QueryContext[int64](juice.ContextWithManager(ctx, db.engine), stTOTPUpdateTimestep, param)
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
	_, err := juice.ExecContext(juice.ContextWithManager(ctxDel, tx), stBackupCodeDeleteByUser, struct{ UserID int64 }{userID})
	cancel()
	if err != nil {
		return fmt.Errorf("postgres: delete backup codes: %w", mapErr(err))
	}
	for _, h := range hashes {
		ctxIns, cancel := withTimeout(ctx)
		_, err := juice.QueryContext[int64](juice.ContextWithManager(ctxIns, tx), stBackupCodeInsert, struct {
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
