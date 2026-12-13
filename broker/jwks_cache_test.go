package broker

import (
	"context"
	"crypto/rsa"
	"errors"
	"sync"
	"testing"
	"time"
)

// T-B5: JWKS-кэш per-provider с TTL и kid-miss refetch.
// Провайдер — httptest (oauthEnv), счётчик fetch — p.jwksFetches().

func newJWKSCacheEnv(t *testing.T, clock *testClock, ttl time.Duration) (*testEnv, *fakeProvider) {
	t.Helper()
	p := newFakeProvider(t, testRSAKey(t), clock.Now)
	var opts []func(*Config)
	if ttl != 0 {
		opts = append(opts, func(c *Config) { c.JWKSCacheTTL = ttl })
	}
	return oauthEnv(t, p, clock, opts...), p
}

func TestJWKSCacheConfig(t *testing.T) {
	t.Run("zero => default 15m", func(t *testing.T) {
		e, _ := newJWKSCacheEnv(t, &testClock{t: time.Unix(1_700_000_000, 0).UTC()}, 0)
		if e.svc.cfg.JWKSCacheTTL != 15*time.Minute {
			t.Fatalf("want 15m, got %s", e.svc.cfg.JWKSCacheTTL)
		}
	})
	t.Run("negative => ErrInvalidConfig", func(t *testing.T) {
		_, err := NewAuthService(Config{JWKSCacheTTL: -time.Second})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("want ErrInvalidConfig, got %v", err)
		}
	})
}

func TestJWKSCacheHitNoRefetch(t *testing.T) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	e, p := newJWKSCacheEnv(t, clock, 5*time.Minute)
	prov := e.svc.cfg.Providers["google"]
	for i := 0; i < 2; i++ {
		pub, err := e.svc.publicKeyForKID(context.Background(), prov, "test-kid-1")
		if err != nil {
			t.Fatalf("verify %d: %v", i, err)
		}
		if pub.N.Cmp(p.key.Public().(*rsa.PublicKey).N) != 0 {
			t.Fatalf("verify %d: wrong key", i)
		}
	}
	if got := p.jwksFetches(); got != 1 {
		t.Fatalf("want 1 fetch, got %d", got)
	}
}

func TestJWKSCacheKidMissRefetch(t *testing.T) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	e, p := newJWKSCacheEnv(t, clock, 5*time.Minute)
	prov := e.svc.cfg.Providers["google"]
	if _, err := e.svc.publicKeyForKID(context.Background(), prov, "test-kid-1"); err != nil {
		t.Fatalf("initial: %v", err)
	}
	// Ротация: провайдер теперь публикует новую kid (за окном anti-herd 2 c).
	clock.Advance(3 * time.Second)
	p.mu.Lock()
	p.kid = "test-kid-2"
	p.mu.Unlock()
	pub, err := e.svc.publicKeyForKID(context.Background(), prov, "test-kid-2")
	if err != nil {
		t.Fatalf("rotated kid: %v", err)
	}
	if pub.N.Cmp(p.key.Public().(*rsa.PublicKey).N) != 0 {
		t.Fatal("rotated kid: wrong key")
	}
	if got := p.jwksFetches(); got != 2 {
		t.Fatalf("want 2 fetches, got %d", got)
	}
}

func TestJWKSCacheTTLExpiredRefetch(t *testing.T) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	e, p := newJWKSCacheEnv(t, clock, 5*time.Minute)
	prov := e.svc.cfg.Providers["google"]
	if _, err := e.svc.publicKeyForKID(context.Background(), prov, "test-kid-1"); err != nil {
		t.Fatalf("initial: %v", err)
	}
	clock.Advance(6 * time.Minute) // TTL истёк
	if _, err := e.svc.publicKeyForKID(context.Background(), prov, "test-kid-1"); err != nil {
		t.Fatalf("after ttl: %v", err)
	}
	if got := p.jwksFetches(); got != 2 {
		t.Fatalf("want 2 fetches, got %d", got)
	}
}

func TestJWKSCacheUnknownKidHerd(t *testing.T) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	e, p := newJWKSCacheEnv(t, clock, 5*time.Minute)
	prov := e.svc.cfg.Providers["google"]
	if _, err := e.svc.publicKeyForKID(context.Background(), prov, "test-kid-1"); err != nil {
		t.Fatalf("initial: %v", err)
	}
	// Серия unknown-kid в окне 2 c: ни одного refetch, сразу miss.
	for i := 0; i < 5; i++ {
		if _, err := e.svc.publicKeyForKID(context.Background(), prov, "unknown-kid"); !errors.Is(err, ErrOAuthFailed) {
			t.Fatalf("call %d: want ErrOAuthFailed, got %v", i, err)
		}
	}
	if got := p.jwksFetches(); got != 1 {
		t.Fatalf("want 1 fetch in window, got %d", got)
	}
	// За окном — один разрешённый refetch, снова miss.
	clock.Advance(3 * time.Second)
	if _, err := e.svc.publicKeyForKID(context.Background(), prov, "unknown-kid"); !errors.Is(err, ErrOAuthFailed) {
		t.Fatalf("after window: want ErrOAuthFailed, got %v", err)
	}
	if got := p.jwksFetches(); got != 2 {
		t.Fatalf("want 2 fetches after window, got %d", got)
	}
}

func TestJWKSCacheConcurrent(t *testing.T) {
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	e, _ := newJWKSCacheEnv(t, clock, 5*time.Minute)
	prov := e.svc.cfg.Providers["google"]
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.svc.publicKeyForKID(context.Background(), prov, "test-kid-1"); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent verify: %v", err)
	}
}
