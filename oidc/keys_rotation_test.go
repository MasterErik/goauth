// Тесты ротации мастер-ключа и fail-fast проверки расшифровки активного
// ключа подписи при старте (EnsureSigningKey / NewProvider).
package oidc

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	icrypto "github.com/mastererik/goauth/internal/crypto"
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
