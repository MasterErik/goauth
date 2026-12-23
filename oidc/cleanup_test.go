// Тесты ленивого троттлинга CleanupRuntimeStates (T-A4): time-gate без
// тикеров — два CreateAuthRequest подряд дают один вызов cleanup; после
// истечения gate-интервала (fake clock) чистка проходит снова.
package oidc

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/mastererik/goauth/store"
)

// cleanupCounter — fake runtimeCleaner поверх fakeStore: считает вызовы
// CleanupRuntimeStates (реальный seam — интерфейс runtimeCleaner).
type cleanupCounter struct {
	*fakeStore
	mu    sync.Mutex
	calls int
}

func (c *cleanupCounter) CleanupRuntimeStates(context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return nil
}

func (c *cleanupCounter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func newCleanupTestStorage(t *testing.T, cleaner *cleanupCounter, now func() time.Time) *Storage {
	t.Helper()
	return newStorage(normalizedConfig{
		cfg:        Config{Runtime: cleaner},
		now:        now,
		authReqTTL: 10 * time.Minute,
		audience:   "test-aud",
	})
}

func validAuthRequest() *oidc.AuthRequest {
	return &oidc.AuthRequest{
		CodeChallenge:       "K~", // непустая строка: форма проверяется на /token
		CodeChallengeMethod: oidc.CodeChallengeMethodS256,
		ResponseType:        oidc.ResponseTypeCode,
		Scopes:              oidc.SpaceDelimitedArray{"openid"},
	}
}

func TestMaybeCleanupRuntimeThrottled(t *testing.T) {
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	now := base
	cleaner := &cleanupCounter{fakeStore: newFakeStore()}
	s := newCleanupTestStorage(t, cleaner, func() time.Time { return now })

	s.maybeCleanupRuntime(context.Background())
	s.maybeCleanupRuntime(context.Background())
	if got := cleaner.count(); got != 1 {
		t.Fatalf("calls after two immediate invocations = %d, want 1", got)
	}

	// Интервал ещё не истёк — чистки нет.
	now = base.Add(runtimeCleanupInterval - time.Second)
	s.maybeCleanupRuntime(context.Background())
	if got := cleaner.count(); got != 1 {
		t.Fatalf("calls before gate expiry = %d, want 1", got)
	}

	// Gate истёк — чистка проходит.
	now = base.Add(runtimeCleanupInterval)
	s.maybeCleanupRuntime(context.Background())
	if got := cleaner.count(); got != 2 {
		t.Fatalf("calls after gate expiry = %d, want 2", got)
	}
}

func TestCreateAuthRequestTriggersCleanupOnce(t *testing.T) {
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	now := base
	cleaner := &cleanupCounter{fakeStore: newFakeStore()}
	s := newCleanupTestStorage(t, cleaner, func() time.Time { return now })
	ctx := context.Background()

	if _, err := s.CreateAuthRequest(ctx, validAuthRequest(), "user-1"); err != nil {
		t.Fatalf("first CreateAuthRequest: %v", err)
	}
	if _, err := s.CreateAuthRequest(ctx, validAuthRequest(), "user-1"); err != nil {
		t.Fatalf("second CreateAuthRequest: %v", err)
	}
	if got := cleaner.count(); got != 1 {
		t.Fatalf("cleanup calls after two CreateAuthRequest = %d, want 1", got)
	}

	// Интервал истёк — следующий вызов снова чистит.
	now = base.Add(runtimeCleanupInterval + time.Minute)
	if _, err := s.CreateAuthRequest(ctx, validAuthRequest(), "user-1"); err != nil {
		t.Fatalf("third CreateAuthRequest: %v", err)
	}
	if got := cleaner.count(); got != 2 {
		t.Fatalf("cleanup calls after gate expiry = %d, want 2", got)
	}
}

// Compile-time: fakeStore остаётся валидным OIDCRuntimeStore для counter'а.
var _ store.OIDCRuntimeStore = (*cleanupCounter)(nil)

type allCleanersCounter struct {
	*fakeStore
	mu             sync.Mutex
	runtimeCalls   int
	refreshCalls   int
	ephemeralCalls int
	emailCalls     int
}

func (a *allCleanersCounter) CleanupRuntimeStates(context.Context) error {
	a.mu.Lock()
	a.runtimeCalls++
	a.mu.Unlock()
	return nil
}

func (a *allCleanersCounter) CleanupExpiredEmailTokens(context.Context) error {
	a.mu.Lock()
	a.emailCalls++
	a.mu.Unlock()
	return nil
}

type refreshCleanerStub struct {
	*allCleanersCounter
}

func (r *refreshCleanerStub) CleanupExpired(context.Context) error {
	r.mu.Lock()
	r.refreshCalls++
	r.mu.Unlock()
	return nil
}

type ephemeralCleanerStub struct {
	*allCleanersCounter
}

func (e *ephemeralCleanerStub) CleanupExpired(context.Context) error {
	e.mu.Lock()
	e.ephemeralCalls++
	e.mu.Unlock()
	return nil
}

func TestMaybeCleanupInvokesAllCleanersAndTriggers(t *testing.T) {
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	now := base
	fake := newFakeStore()
	c := &allCleanersCounter{fakeStore: fake}
	ref := &refreshCleanerStub{allCleanersCounter: c}
	eph := &ephemeralCleanerStub{allCleanersCounter: c}
	s := newStorage(normalizedConfig{
		cfg: Config{
			Users:     c,
			Runtime:   c,
			Refresh:   ref,
			Ephemeral: eph,
		},
		now:        func() time.Time { return now },
		authReqTTL: 10 * time.Minute,
		accessTTL:  15 * time.Minute,
		audience:   "test-aud",
	})
	ctx := context.Background()

	// 1. CreateAccessToken триггерит чистку всех четырёх таблиц.
	if _, _, err := s.CreateAccessToken(ctx, &authRequestState{id: "r1", subject: "sub-1"}); err != nil {
		t.Fatalf("CreateAccessToken: %v", err)
	}
	c.mu.Lock()
	if c.runtimeCalls != 1 || c.refreshCalls != 1 || c.ephemeralCalls != 1 || c.emailCalls != 1 {
		t.Fatalf("after CreateAccessToken: runtime=%d refresh=%d ephemeral=%d email=%d, want all 1",
			c.runtimeCalls, c.refreshCalls, c.ephemeralCalls, c.emailCalls)
	}
	c.mu.Unlock()

	// 2. TerminateSession сразу после — затроттлено.
	if err := s.TerminateSession(ctx, "missing-sub", "c1"); err != nil {
		t.Fatalf("TerminateSession: %v", err)
	}
	c.mu.Lock()
	if c.runtimeCalls != 1 {
		t.Fatalf("TerminateSession bypassed throttle: runtime=%d", c.runtimeCalls)
	}
	c.mu.Unlock()

	// После истечения интервала TerminateSession триггерит чистку.
	now = now.Add(runtimeCleanupInterval)
	if err := s.TerminateSession(ctx, "missing-sub", "c1"); err != nil {
		t.Fatalf("TerminateSession 2: %v", err)
	}
	c.mu.Lock()
	if c.runtimeCalls != 2 || c.refreshCalls != 2 || c.ephemeralCalls != 2 || c.emailCalls != 2 {
		t.Fatalf("after TerminateSession: runtime=%d refresh=%d ephemeral=%d email=%d, want all 2",
			c.runtimeCalls, c.refreshCalls, c.ephemeralCalls, c.emailCalls)
	}
	c.mu.Unlock()

	// 3. RevokeToken после истечения интервала триггерит чистку.
	now = now.Add(runtimeCleanupInterval)
	if err := s.RevokeToken(ctx, "unknown-jti", "", ""); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	c.mu.Lock()
	if c.runtimeCalls != 3 || c.refreshCalls != 3 || c.ephemeralCalls != 3 || c.emailCalls != 3 {
		t.Fatalf("after RevokeToken: runtime=%d refresh=%d ephemeral=%d email=%d, want all 3",
			c.runtimeCalls, c.refreshCalls, c.ephemeralCalls, c.emailCalls)
	}
	c.mu.Unlock()
}

type sharedAllCleaners struct {
	*fakeStore
	mu           sync.Mutex
	expiredCalls int
	sessionCalls int
	runtimeCalls int
	emailCalls   int
}

var (
	_ store.RefreshStore     = (*sharedAllCleaners)(nil)
	_ store.EphemeralStore   = (*sharedAllCleaners)(nil)
	_ store.SessionStore     = (*sharedAllCleaners)(nil)
	_ store.SessionCleaner   = (*sharedAllCleaners)(nil)
	_ store.OIDCRuntimeStore = (*sharedAllCleaners)(nil)
	_ store.RuntimeCleaner   = (*sharedAllCleaners)(nil)
)

func (s *sharedAllCleaners) CleanupExpired(context.Context) error {
	s.mu.Lock()
	s.expiredCalls++
	s.mu.Unlock()
	return nil
}

func (s *sharedAllCleaners) CleanupExpiredSessions(context.Context) error {
	s.mu.Lock()
	s.sessionCalls++
	s.mu.Unlock()
	return nil
}

func (s *sharedAllCleaners) CleanupRuntimeStates(context.Context) error {
	s.mu.Lock()
	s.runtimeCalls++
	s.mu.Unlock()
	return nil
}

func (s *sharedAllCleaners) CleanupExpiredEmailTokens(context.Context) error {
	s.mu.Lock()
	s.emailCalls++
	s.mu.Unlock()
	return nil
}

// nonComparableStore — value-тип со слайсом (несравним через == в Go):
// проверяем, что sameStoreInstance не паникует на несравнимых реализациях.
type nonComparableStore struct {
	*fakeStore
	tag []byte
}

func (n nonComparableStore) CleanupExpired(context.Context) error { return nil }

func TestMaybeCleanupDeduplicatesSharedRefreshAndEphemeralAndCleansSessions(t *testing.T) {
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	now := base
	shared := &sharedAllCleaners{fakeStore: newFakeStore()}

	st := newStorage(normalizedConfig{
		cfg: Config{
			Users:     shared,
			Sessions:  shared,
			Refresh:   shared,
			Ephemeral: shared,
			Runtime:   shared,
		},
		now:        func() time.Time { return now },
		authReqTTL: 10 * time.Minute,
		audience:   "test-aud",
	})

	st.maybeCleanupRuntime(context.Background())

	shared.mu.Lock()
	defer shared.mu.Unlock()
	if shared.expiredCalls != 1 {
		t.Errorf("CleanupExpired calls = %d, want 1 (deduplicated)", shared.expiredCalls)
	}
	if shared.sessionCalls != 1 {
		t.Errorf("CleanupExpiredSessions calls = %d, want 1", shared.sessionCalls)
	}
	if shared.runtimeCalls != 1 {
		t.Errorf("CleanupRuntimeStates calls = %d, want 1", shared.runtimeCalls)
	}
	if shared.emailCalls != 1 {
		t.Errorf("CleanupExpiredEmailTokens calls = %d, want 1", shared.emailCalls)
	}

	// Проверка отсутствия паники при несравнимых типах.
	nc := nonComparableStore{fakeStore: newFakeStore(), tag: []byte("x")}
	if sameStoreInstance(nc, nc) {
		t.Error("sameStoreInstance returned true for non-comparable type")
	}
}

func TestMaybeCleanupCallsSessionCleanerFromFallbackStores(t *testing.T) {
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	now := base

	// Sessions == nil, но Ephemeral реализует store.SessionCleaner.
	fallback := &sharedAllCleaners{fakeStore: newFakeStore()}
	st := newStorage(normalizedConfig{
		cfg: Config{
			Ephemeral: fallback,
		},
		now:        func() time.Time { return now },
		authReqTTL: 10 * time.Minute,
		audience:   "test-aud",
	})
	st.maybeCleanupRuntime(context.Background())
	fallback.mu.Lock()
	got := fallback.sessionCalls
	fallback.mu.Unlock()
	if got != 1 {
		t.Fatalf("fallback CleanupExpiredSessions calls = %d, want 1", got)
	}

	// Sessions и Refresh оба реализуют store.SessionCleaner — вызывается ровно один раз (Sessions).
	sessStore := &sharedAllCleaners{fakeStore: newFakeStore()}
	refStore := &sharedAllCleaners{fakeStore: newFakeStore()}
	st2 := newStorage(normalizedConfig{
		cfg: Config{
			Sessions: sessStore,
			Refresh:  refStore,
		},
		now:        func() time.Time { return now },
		authReqTTL: 10 * time.Minute,
		audience:   "test-aud",
	})
	st2.maybeCleanupRuntime(context.Background())
	sessStore.mu.Lock()
	sessCalls := sessStore.sessionCalls
	sessStore.mu.Unlock()
	refStore.mu.Lock()
	refCalls := refStore.sessionCalls
	refStore.mu.Unlock()
	if sessCalls != 1 || refCalls != 0 {
		t.Fatalf("session cleanup calls: sessions=%d refresh=%d, want 1, 0", sessCalls, refCalls)
	}
}
