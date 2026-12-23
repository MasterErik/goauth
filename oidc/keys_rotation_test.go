// Тесты ротации мастер-ключа и fail-fast проверки расшифровки активного
// ключа подписи при старте (EnsureSigningKey / NewProvider).
package oidc

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/store"
)

func seedActiveSigningKey(t *testing.T, fake *fakeStore, kr *icrypto.Keyring) string {
	t.Helper()
	st, err := NewStorage(Config{
		Issuer:    testIssuer,
		Users:     fake,
		Clients:   fake,
		Keys:      fake,
		Ephemeral: fake,
		Refresh:   fake,
		Keyring:   testOIDCKeyring{kr: kr},
	})
	if err != nil {
		t.Fatalf("NewStorage seed: %v", err)
	}
	if err := st.EnsureSigningKey(context.Background()); err != nil {
		t.Fatalf("EnsureSigningKey seed: %v", err)
	}
	active, err := fake.ActiveSigningKey(context.Background())
	if err != nil {
		t.Fatalf("ActiveSigningKey seed: %v", err)
	}
	return active.KID
}

func TestEnsureSigningKeyFailFastOnUndecryptableActiveKey(t *testing.T) {
	keyA := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	keyB := []byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	cases := []struct {
		name      string
		setupSeed func(t *testing.T, fake *fakeStore)
		newKR     func(t *testing.T) *icrypto.Keyring
	}{
		{
			name: "unknown key_id fails fast",
			setupSeed: func(t *testing.T, fake *fakeStore) {
				kr, err := icrypto.NewKeyring(map[string][]byte{"k1": keyA}, "k1")
				if err != nil {
					t.Fatalf("seed keyring: %v", err)
				}
				seedActiveSigningKey(t, fake, kr)
			},
			newKR: func(t *testing.T) *icrypto.Keyring {
				kr, err := icrypto.NewKeyring(map[string][]byte{"k2": keyB}, "k2")
				if err != nil {
					t.Fatalf("new keyring: %v", err)
				}
				return kr
			},
		},
		{
			name: "same key_id with wrong key material fails fast",
			setupSeed: func(t *testing.T, fake *fakeStore) {
				kr, err := icrypto.NewKeyring(map[string][]byte{"k1": keyA}, "k1")
				if err != nil {
					t.Fatalf("seed keyring: %v", err)
				}
				seedActiveSigningKey(t, fake, kr)
			},
			newKR: func(t *testing.T) *icrypto.Keyring {
				kr, err := icrypto.NewKeyring(map[string][]byte{"k1": keyB}, "k1")
				if err != nil {
					t.Fatalf("new keyring: %v", err)
				}
				return kr
			},
		},
		{
			name: "corrupted private_key_enc fails fast",
			setupSeed: func(t *testing.T, fake *fakeStore) {
				kr, err := icrypto.NewKeyring(map[string][]byte{"k1": keyA}, "k1")
				if err != nil {
					t.Fatalf("seed keyring: %v", err)
				}
				seedActiveSigningKey(t, fake, kr)
				fake.mu.Lock()
				fake.keys[0].PrivateKeyEnc = []byte{1, 0, 2, 'k', '1', 0, 1, 2}
				fake.mu.Unlock()
			},
			newKR: func(t *testing.T) *icrypto.Keyring {
				kr, err := icrypto.NewKeyring(map[string][]byte{"k1": keyA}, "k1")
				if err != nil {
					t.Fatalf("new keyring: %v", err)
				}
				return kr
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeStore()
			tc.setupSeed(t, fake)
			kr := tc.newKR(t)
			cfg := Config{
				Issuer:    testIssuer,
				Users:     fake,
				Clients:   fake,
				Keys:      fake,
				Ephemeral: fake,
				Refresh:   fake,
				Keyring:   testOIDCKeyring{kr: kr},
			}

			st, err := NewStorage(cfg)
			if err != nil {
				t.Fatalf("NewStorage: %v", err)
			}
			err = st.EnsureSigningKey(context.Background())
			if err == nil {
				t.Fatal("EnsureSigningKey succeeded on undecryptable active key, want error")
			}
			if !strings.Contains(err.Error(), "signing key") {
				t.Fatalf("unexpected EnsureSigningKey error: %v", err)
			}

			if _, _, err := NewProvider(context.Background(), cfg); err == nil {
				t.Fatal("NewProvider succeeded on undecryptable active key, want fail-fast error")
			} else if !errors.Is(err, icrypto.ErrDecrypt) && !errors.Is(err, icrypto.ErrInvalidEnvelope) {
				t.Fatalf("NewProvider error = %v, want decrypt/envelope error", err)
			}
		})
	}
}

func TestEnsureSigningKeySucceedsWithPreviousMasterKey(t *testing.T) {
	keyOld := []byte("11111111111111111111111111111111")
	keyNew := []byte("22222222222222222222222222222222")

	oldKR, err := icrypto.NewKeyring(map[string][]byte{"k1": keyOld}, "k1")
	if err != nil {
		t.Fatalf("old keyring: %v", err)
	}
	fake := newFakeStore()
	kidOld := seedActiveSigningKey(t, fake, oldKR)

	// Ротация APP_MASTER_KEY: активный ключ k2, предыдущий k1 в keyring.
	rotatedKR, err := icrypto.NewKeyring(map[string][]byte{
		"k1": keyOld,
		"k2": keyNew,
	}, "k2")
	if err != nil {
		t.Fatalf("rotated keyring: %v", err)
	}

	now := time.Now()
	cfg := Config{
		Issuer:        testIssuer,
		Users:         fake,
		Clients:       fake,
		Keys:          fake,
		Ephemeral:     fake,
		Refresh:       fake,
		Keyring:       testOIDCKeyring{kr: rotatedKR},
		SigningKeyTTL: 90 * 24 * time.Hour,
		Now:           func() time.Time { return now },
	}

	provider, st, err := NewProvider(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewProvider with previous key: %v", err)
	}
	if provider == nil {
		t.Fatal("provider is nil")
	}
	sk, err := st.SigningKey(context.Background())
	if err != nil {
		t.Fatalf("SigningKey: %v", err)
	}
	if sk.ID() != kidOld {
		t.Fatalf("SigningKey ID = %q, want %q", sk.ID(), kidOld)
	}

	// Когда наступает overlap-окно, новый ключ шифруется активным k2,
	// и последующий старт уже без k1 проходит успешно.
	now = now.Add(89*24*time.Hour + time.Hour)
	if err := st.EnsureSigningKey(context.Background()); err != nil {
		t.Fatalf("EnsureSigningKey rotate: %v", err)
	}
	k2OnlyKR, err := icrypto.NewKeyring(map[string][]byte{"k2": keyNew}, "k2")
	if err != nil {
		t.Fatalf("k2Only keyring: %v", err)
	}
	cfg.Keyring = testOIDCKeyring{kr: k2OnlyKR}
	st2, err := NewStorage(cfg)
	if err != nil {
		t.Fatalf("NewStorage k2Only: %v", err)
	}
	if err := st2.EnsureSigningKey(context.Background()); err != nil {
		t.Fatalf("EnsureSigningKey k2Only: %v", err)
	}
	sk2, err := st2.SigningKey(context.Background())
	if err != nil {
		t.Fatalf("SigningKey k2Only: %v", err)
	}
	if sk2.ID() == kidOld {
		t.Fatal("expected new signing key encrypted under k2")
	}
}

type countingKeyStore struct {
	store.KeyStore
	activeCalls atomic.Int64
	keysCalls   atomic.Int64
	retireCalls atomic.Int64
	ensureCalls atomic.Int64
}

func (c *countingKeyStore) ActiveSigningKey(ctx context.Context) (store.SigningKey, error) {
	c.activeCalls.Add(1)
	return c.KeyStore.ActiveSigningKey(ctx)
}

func (c *countingKeyStore) SigningKeys(ctx context.Context) ([]store.SigningKey, error) {
	c.keysCalls.Add(1)
	return c.KeyStore.SigningKeys(ctx)
}

func (c *countingKeyStore) EnsureActiveSigningKey(ctx context.Context, cand store.NewSigningKey) (store.SigningKey, error) {
	c.ensureCalls.Add(1)
	return c.KeyStore.EnsureActiveSigningKey(ctx, cand)
}

func (c *countingKeyStore) RetireSigningKey(ctx context.Context, kid string) error {
	c.retireCalls.Add(1)
	return c.KeyStore.RetireSigningKey(ctx, kid)
}

type countingKeyring struct {
	EnvelopeKeyring
	decryptCalls atomic.Int64
}

func (c *countingKeyring) Decrypt(purpose string, aad AAD, envelope []byte) ([]byte, error) {
	c.decryptCalls.Add(1)
	return c.EnvelopeKeyring.Decrypt(purpose, aad, envelope)
}

func TestSigningKeyAndKeySetTTLCacheAndInvalidation(t *testing.T) {
	fake := newFakeStore()
	keys := &countingKeyStore{KeyStore: fake}
	kr := &countingKeyring{EnvelopeKeyring: testOIDCKeyring{kr: testKeyring(t)}}

	var mu sync.Mutex
	// Стартуем на -65m от wall-clock, чтобы k1 (TTL 2h) и k2 после сдвига на +61m
	// оба были валидны в fakeStore.SigningKeys по wall-clock.
	now := time.Now().Add(-65 * time.Minute)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	st, err := NewStorage(Config{
		Issuer:             testIssuer,
		Users:              fake,
		Clients:            fake,
		Keys:               keys,
		Ephemeral:          fake,
		Refresh:            fake,
		Keyring:            kr,
		SigningKeyTTL:      2 * time.Hour,
		SigningKeyCacheTTL: 5 * time.Minute,
		AccessTokenTTL:     15 * time.Minute,
		IDTokenTTL:         15 * time.Minute,
		Now:                getNow,
	})
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	ctx := context.Background()

	// 1. EnsureSigningKey создаёт k1 и прогревает кэш активного ключа.
	if err := st.EnsureSigningKey(ctx); err != nil {
		t.Fatalf("EnsureSigningKey: %v", err)
	}
	if got := kr.decryptCalls.Load(); got != 1 {
		t.Fatalf("decryptCalls after EnsureSigningKey = %d, want 1", got)
	}
	activeAfterEnsure := keys.activeCalls.Load()

	// 2. Повторные SigningKey в пределах SigningKeyCacheTTL (5m) идут из кэша
	// без обращений к БД и без Decrypt.
	k1, err := st.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey 1: %v", err)
	}
	advance(4 * time.Minute)
	k1Again, err := st.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey 2: %v", err)
	}
	if k1Again.ID() != k1.ID() {
		t.Fatalf("cached kid = %q, want %q", k1Again.ID(), k1.ID())
	}
	if keys.activeCalls.Load() != activeAfterEnsure {
		t.Fatalf("ActiveSigningKey called on cache hit: got %d, want %d", keys.activeCalls.Load(), activeAfterEnsure)
	}
	if kr.decryptCalls.Load() != 1 {
		t.Fatalf("Decrypt called on cache hit: got %d, want 1", kr.decryptCalls.Load())
	}

	// 3. KeySet кэшируется на SigningKeyCacheTTL и возвращает копию слайса.
	ks1, err := st.KeySet(ctx)
	if err != nil {
		t.Fatalf("KeySet 1: %v", err)
	}
	if len(ks1) != 1 || keys.keysCalls.Load() != 1 {
		t.Fatalf("KeySet 1 len=%d calls=%d, want 1, 1", len(ks1), keys.keysCalls.Load())
	}
	ks1[0] = nil // мутация возвращённого слайса не должна портить кэш
	ks2, err := st.KeySet(ctx)
	if err != nil {
		t.Fatalf("KeySet 2: %v", err)
	}
	if keys.keysCalls.Load() != 1 {
		t.Fatalf("SigningKeys called on KeySet cache hit: got %d, want 1", keys.keysCalls.Load())
	}
	if len(ks2) != 1 || ks2[0] == nil || ks2[0].ID() != k1.ID() {
		t.Fatalf("KeySet cache corrupted by caller mutation: %+v", ks2)
	}

	// 4. После истечения SigningKeyCacheTTL (вне overlap) кэш обновляется.
	advance(54 * time.Minute) // всего +58m: осталось 1h02m > overlap 1h
	k1Refreshed, err := st.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey refresh: %v", err)
	}
	if k1Refreshed.ID() != k1.ID() {
		t.Fatalf("unexpected rotation before overlap: got %q, want %q", k1Refreshed.ID(), k1.ID())
	}
	if kr.decryptCalls.Load() != 2 {
		t.Fatalf("decryptCalls after TTL refresh = %d, want 2", kr.decryptCalls.Load())
	}
	// Свежий KeySet кэшируется на 5m (до +63m).
	ksBeforeRot, err := st.KeySet(ctx)
	if err != nil {
		t.Fatalf("KeySet before rotation: %v", err)
	}
	if len(ksBeforeRot) != 1 || keys.keysCalls.Load() != 2 {
		t.Fatalf("KeySet before rotation len=%d calls=%d, want 1, 2", len(ksBeforeRot), keys.keysCalls.Load())
	}

	// 5. Сдвиг на +3m (всего +61m): TTL кэшей (5m, до +63m) ЕЩЁ НЕ истёк,
	// но остаток жизни k1 = 59m <= overlap 1h. SigningKey обязан промахнуться
	// по overlap, ротировать ключ на k2 и немедленно инвалидировать кэш KeySet.
	advance(3 * time.Minute)
	k2, err := st.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey rotate: %v", err)
	}
	if k2.ID() == k1.ID() {
		t.Fatal("expected rotation when remaining life <= overlap despite active cache TTL")
	}
	ksAfterRot, err := st.KeySet(ctx)
	if err != nil {
		t.Fatalf("KeySet after rotation: %v", err)
	}
	if keys.keysCalls.Load() != 3 {
		t.Fatalf("KeySet cache was not invalidated after kid rotation: calls=%d, want 3", keys.keysCalls.Load())
	}
	if len(ksAfterRot) != 2 {
		t.Fatalf("KeySet after rotation len=%d, want 2 (retired k1 + active k2)", len(ksAfterRot))
	}

	// 6. EnsureSigningKey сбрасывает кэш KeySet даже без смены kid.
	if err := st.EnsureSigningKey(ctx); err != nil {
		t.Fatalf("EnsureSigningKey reset KeySet: %v", err)
	}
	if _, err := st.KeySet(ctx); err != nil {
		t.Fatalf("KeySet after EnsureSigningKey: %v", err)
	}
	if keys.keysCalls.Load() != 4 {
		t.Fatalf("EnsureSigningKey did not reset KeySet cache: calls=%d, want 4", keys.keysCalls.Load())
	}
}

// barrierKeyStore — fallback KeyStore (без SigningKeyRotator), который
// синхронизирует N горутин сразу после ActiveSigningKey, гарантируя гонку
// RetireSigningKey с store.ErrNotFound у N-1 проигравших.
type barrierKeyStore struct {
	store.KeyStore
	activeGate  chan struct{}
	waiting     atomic.Int32
	target      int32
	notFoundErr atomic.Int32
}

func (b *barrierKeyStore) ActiveSigningKey(ctx context.Context) (store.SigningKey, error) {
	k, err := b.KeyStore.ActiveSigningKey(ctx)
	if err == nil && b.target > 0 {
		if b.waiting.Add(1) == b.target {
			close(b.activeGate)
		} else {
			<-b.activeGate
		}
	}
	return k, err
}

func (b *barrierKeyStore) RetireSigningKey(ctx context.Context, kid string) error {
	err := b.KeyStore.RetireSigningKey(ctx, kid)
	if errors.Is(err, store.ErrNotFound) {
		b.notFoundErr.Add(1)
	}
	return err
}

func TestSigningKeyConcurrentRotationFallbackHandlesErrNotFound(t *testing.T) {
	fake := newFakeStore()
	var mu sync.Mutex
	now := time.Now().Add(-65 * time.Minute)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	const n = 8
	bks := &barrierKeyStore{
		KeyStore:   fake,
		activeGate: make(chan struct{}),
	}
	st, err := NewStorage(Config{
		Issuer:         testIssuer,
		Users:          fake,
		Clients:        fake,
		Keys:           bks,
		Ephemeral:      fake,
		Refresh:        fake,
		Keyring:        testOIDCKeyring{kr: testKeyring(t)},
		SigningKeyTTL:  2 * time.Hour,
		AccessTokenTTL: 15 * time.Minute,
		IDTokenTTL:     15 * time.Minute,
		Now:            getNow,
	})
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	ctx := context.Background()
	if err := st.EnsureSigningKey(ctx); err != nil {
		t.Fatalf("initial EnsureSigningKey: %v", err)
	}
	k1, err := st.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey 1: %v", err)
	}

	// Включаем барьер и переводим часы в окно overlap.
	bks.target = n
	mu.Lock()
	now = now.Add(65 * time.Minute)
	mu.Unlock()

	kids := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sk, err := st.SigningKey(ctx)
			errs[i] = err
			if sk != nil {
				kids[i] = sk.ID()
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d failed during concurrent fallback rotation: %v", i, errs[i])
		}
		if kids[i] == "" || kids[i] == k1.ID() || kids[i] != kids[0] {
			t.Fatalf("divergent/unrotated kids = %v (old=%q)", kids, k1.ID())
		}
	}
	if got := bks.notFoundErr.Load(); got != n-1 {
		t.Fatalf("RetireSigningKey ErrNotFound count = %d, want %d (barrier race)", got, n-1)
	}
	if got := fake.keyCreateCount(); got != 2 {
		t.Fatalf("keyCreateCount = %d, want 2", got)
	}
}

// rotatorFakeStore реализует store.SigningKeyRotator поверх fakeStore
// (эмулирует pg_advisory_xact_lock на время EnsureOrRotateSigningKey).
type rotatorFakeStore struct {
	*fakeStore
	now           func() time.Time
	rotateMu      sync.Mutex
	rotatorCalls  atomic.Int64
	generateCalls atomic.Int64
	fallbackCalls atomic.Int64
}

var _ store.SigningKeyRotator = (*rotatorFakeStore)(nil)

func (r *rotatorFakeStore) ActiveSigningKey(ctx context.Context) (store.SigningKey, error) {
	r.fallbackCalls.Add(1)
	return r.fakeStore.ActiveSigningKey(ctx)
}

func (r *rotatorFakeStore) RetireSigningKey(ctx context.Context, kid string) error {
	r.fallbackCalls.Add(1)
	return r.fakeStore.RetireSigningKey(ctx, kid)
}

func (r *rotatorFakeStore) EnsureActiveSigningKey(ctx context.Context, c store.NewSigningKey) (store.SigningKey, error) {
	r.fallbackCalls.Add(1)
	return r.fakeStore.EnsureActiveSigningKey(ctx, c)
}

func (r *rotatorFakeStore) EnsureOrRotateSigningKey(ctx context.Context, overlap time.Duration, generate func() (store.NewSigningKey, error)) (store.SigningKey, error) {
	r.rotatorCalls.Add(1)
	r.rotateMu.Lock()
	defer r.rotateMu.Unlock()

	now := r.now()
	r.fakeStore.mu.Lock()
	for i := range r.fakeStore.keys {
		if r.fakeStore.keys[i].Status == "active" && !r.fakeStore.keys[i].ExpiresAt.After(now) {
			r.fakeStore.keys[i].Status = "retired"
		}
	}
	for i := range r.fakeStore.keys {
		k := r.fakeStore.keys[i]
		if k.Status == "active" && !k.NotBefore.After(now) && k.ExpiresAt.After(now) {
			if k.ExpiresAt.Sub(now) > overlap {
				r.fakeStore.mu.Unlock()
				return k, nil
			}
			r.fakeStore.keys[i].Status = "retired"
			break
		}
	}
	r.fakeStore.mu.Unlock()

	r.generateCalls.Add(1)
	cand, err := generate()
	if err != nil {
		return store.SigningKey{}, err
	}
	r.fakeStore.mu.Lock()
	defer r.fakeStore.mu.Unlock()
	r.fakeStore.keyCreates++
	r.fakeStore.nextID++
	created := store.SigningKey{
		ID: r.fakeStore.nextID, KID: cand.KID, Alg: cand.Alg, Status: "active",
		NotBefore: cand.NotBefore, ExpiresAt: cand.ExpiresAt,
		PublicKey: cand.PublicKey, PrivateKeyEnc: cand.PrivateKeyEnc,
	}
	r.fakeStore.keys = append(r.fakeStore.keys, created)
	return created, nil
}

func TestSigningKeyRotatorPathAtomicConcurrentRotation(t *testing.T) {
	var mu sync.Mutex
	now := time.Now().Add(-65 * time.Minute)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	rot := &rotatorFakeStore{fakeStore: newFakeStore(), now: getNow}

	st, err := NewStorage(Config{
		Issuer:             testIssuer,
		Users:              rot.fakeStore,
		Clients:            rot.fakeStore,
		Keys:               rot,
		Ephemeral:          rot.fakeStore,
		Refresh:            rot.fakeStore,
		Keyring:            testOIDCKeyring{kr: testKeyring(t)},
		SigningKeyTTL:      2 * time.Hour,
		SigningKeyCacheTTL: time.Minute,
		AccessTokenTTL:     15 * time.Minute,
		IDTokenTTL:         15 * time.Minute,
		Now:                getNow,
	})
	if err != nil {
		t.Fatalf("NewStorage: %v", err)
	}
	ctx := context.Background()

	if err := st.EnsureSigningKey(ctx); err != nil {
		t.Fatalf("EnsureSigningKey 1: %v", err)
	}
	k1, err := st.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey 1: %v", err)
	}
	if rot.fallbackCalls.Load() != 0 {
		t.Fatalf("fallback KeyStore methods called %d times, want 0", rot.fallbackCalls.Load())
	}
	if rot.generateCalls.Load() != 1 {
		t.Fatalf("generateCalls = %d, want 1", rot.generateCalls.Load())
	}

	// После истечения cache TTL, но вне overlap: EnsureOrRotateSigningKey не вызывает generate.
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	k1Same, err := st.SigningKey(ctx)
	if err != nil {
		t.Fatalf("SigningKey fresh refresh: %v", err)
	}
	if k1Same.ID() != k1.ID() || rot.generateCalls.Load() != 1 {
		t.Fatalf("fresh refresh kid=%q generateCalls=%d, want kid=%q generateCalls=1",
			k1Same.ID(), rot.generateCalls.Load(), k1.ID())
	}

	// Вход в overlap: 8 параллельных горутин ротируют ключ ровно один раз.
	mu.Lock()
	now = now.Add(60 * time.Minute)
	mu.Unlock()

	const n = 8
	kids := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sk, err := st.SigningKey(ctx)
			errs[i] = err
			if sk != nil {
				kids[i] = sk.ID()
			}
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d: %v", i, errs[i])
		}
		if kids[i] == "" || kids[i] == k1.ID() || kids[i] != kids[0] {
			t.Fatalf("parallel rotator kids = %v (old=%q)", kids, k1.ID())
		}
	}
	if rot.generateCalls.Load() != 2 {
		t.Fatalf("generateCalls after concurrent rotation = %d, want 2", rot.generateCalls.Load())
	}
	if rot.fallbackCalls.Load() != 0 {
		t.Fatalf("fallback KeyStore methods called %d times, want 0", rot.fallbackCalls.Load())
	}
}
