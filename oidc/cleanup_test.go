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
	return &Storage{
		cfg: normalizedConfig{
			cfg:        Config{Runtime: cleaner},
			now:        now,
			authReqTTL: 10 * time.Minute,
			audience:   "test-aud",
		},
		pending:     map[string]*authRequestState{},
		codes:       map[string]string{},
		usedCodes:   map[string]usedCode{},
		refreshMeta: map[string]*refreshMeta{},
		accessMeta:  map[string]*accessMeta{},
	}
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
