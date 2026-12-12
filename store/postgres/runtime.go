// Методы DB (этап 6): OIDCRuntimeStore (персистентное состояние OP),
// FederatedIdentityStore (линковка auth.federated_identities) и
// touch/одиночный отзыв сессий (idle 12ч в web).
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/go-juicedev/juice"

	"github.com/mastererik/goauth/store"
)

var (
	_ store.OIDCRuntimeStore = (*DB)(nil)
)

// --- OIDCRuntimeStore ---------------------------------------------------------

func (db *DB) SaveRuntimeState(ctx context.Context, s store.NewRuntimeState) error {
	param := struct {
		Kind      store.OIDCRuntimeKind
		Key       string
		Subject   *string
		FamilyID  *string
		Payload   []byte
		ExpiresAt time.Time
	}{Kind: s.Kind, Key: s.Key, Payload: s.Payload, ExpiresAt: s.ExpiresAt}
	if s.Subject != "" {
		param.Subject = &s.Subject
	}
	if s.FamilyID != "" {
		param.FamilyID = &s.FamilyID
	}
	if _, err := query[int64](ctx, db.engine, stStateUpsert, param); err != nil {
		return fmt.Errorf("postgres: save runtime state: %w", err)
	}
	return nil
}

func (db *DB) RuntimeState(ctx context.Context, kind store.OIDCRuntimeKind, key string) (store.RuntimeState, error) {
	param := struct {
		Kind store.OIDCRuntimeKind
		Key  string
	}{kind, key}
	st, err := query[store.RuntimeState](ctx, db.engine, stStateGet, param)
	if err != nil {
		return store.RuntimeState{}, fmt.Errorf("postgres: get runtime state: %w", err)
	}
	return st, nil
}

// DeleteRuntimeState идемпотентен: ноль затронутых строк — не ошибка.
func (db *DB) DeleteRuntimeState(ctx context.Context, kind store.OIDCRuntimeKind, key string) error {
	param := struct {
		Kind store.OIDCRuntimeKind
		Key  string
	}{kind, key}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stStateDelete, param); err != nil {
		return fmt.Errorf("postgres: delete runtime state: %w", mapErr(err))
	}
	return nil
}

func (db *DB) DeleteRuntimeStateBySubject(ctx context.Context, kind store.OIDCRuntimeKind, subject string) error {
	param := struct {
		Kind    store.OIDCRuntimeKind
		Subject string
	}{kind, subject}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stStateDeleteBySubject, param); err != nil {
		return fmt.Errorf("postgres: delete runtime state by subject: %w", mapErr(err))
	}
	return nil
}

func (db *DB) DeleteRuntimeStateByFamily(ctx context.Context, familyID string) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stStateDeleteByFamily, struct{ FamilyID string }{familyID}); err != nil {
		return fmt.Errorf("postgres: delete runtime state by family: %w", mapErr(err))
	}
	return nil
}

// CleanupRuntimeStates — ленивая чистка истёкших runtime-строк (вызывается
// из горячих путей oidc-адаптера; собственных тикеров нет).
func (db *DB) CleanupRuntimeStates(ctx context.Context) error {
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stStateCleanupExpired, nil); err != nil {
		return fmt.Errorf("postgres: cleanup runtime states: %w", mapErr(err))
	}
	return nil
}

// --- FederatedIdentityStore (broker, этап 6) ----------------------------------

// UserByFederatedIdentity — локальный пользователь по (provider, subject).
func (db *DB) UserByFederatedIdentity(ctx context.Context, provider, subject string) (store.User, error) {
	param := struct {
		Provider string
		Subject  string
	}{provider, subject}
	user, err := query[store.User](ctx, db.engine, stFederatedUser, param)
	if err != nil {
		return store.User{}, fmt.Errorf("postgres: federated user: %w", err)
	}
	return user, nil
}

// LinkFederatedIdentity привязывает (provider, subject) к userID.
// Повторная привязка той же пары к тому же пользователю — успех;
// конфликт с другим пользователем — store.ErrConflict.
func (db *DB) LinkFederatedIdentity(ctx context.Context, userID int64, provider, subject string) error {
	param := struct {
		UserID   int64
		Provider string
		Subject  string
	}{userID, provider, subject}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	res, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stFederatedLink, param)
	if err != nil {
		return fmt.Errorf("postgres: link federated identity: %w", mapErr(err))
	}
	// DO UPDATE ... WHERE не совпал (пара привязана к другому пользователю):
	// RETURNING пуст, RowsAffected == 0.
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return store.ErrConflict
	}
	return nil
}

// --- Сессии: touch last_seen и одиночный отзыв (web, idle 12ч) ----------------

// TouchSessionLastSeen продвигает last_seen_at живой сессии (idle-таймаут).
func (db *DB) TouchSessionLastSeen(ctx context.Context, tokenHash []byte, now time.Time) error {
	param := struct {
		Hash []byte
		Now  time.Time
	}{tokenHash, now}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stSessionTouch, param); err != nil {
		return fmt.Errorf("postgres: touch session: %w", mapErr(err))
	}
	return nil
}

// RevokeSessionByTokenHash гасит одну сессию (idle-истёкшая или logout).
func (db *DB) RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error {
	param := struct{ Hash []byte }{tokenHash}
	ctx, cancel := withTimeout(ctx)
	defer cancel()
	if _, err := juice.ExecContext(juice.ContextWithManager(ctx, db.engine), stSessionRevokeByHash, param); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil // идемпотентно
		}
		return fmt.Errorf("postgres: revoke session: %w", mapErr(err))
	}
	return nil
}
