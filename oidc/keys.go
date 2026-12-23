// Ключи подписи из auth.signing_keys: первый старт генерирует RSA-ключ
// и вставляет его через KeyStore.EnsureActiveSigningKey (postgres:
// pg_advisory_xact_lock вокруг select+insert — параллельные старты дают
// ровно один активный ключ). Приватный ключ — AES-GCM конверт
// internal/crypto (purpose signing-key, AAD "purpose:signing-key:<kid>":
// row-AAD невозможен до INSERT, kid уникален и привязывает конверт).
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/store"
)

// signingKeyAdapter реализует op.SigningKey.
type signingKeyAdapter struct {
	kid string
	alg jose.SignatureAlgorithm
	key *rsa.PrivateKey
}

func (k *signingKeyAdapter) SignatureAlgorithm() jose.SignatureAlgorithm { return k.alg }
func (k *signingKeyAdapter) Key() any                                    { return k.key }
func (k *signingKeyAdapter) ID() string                                  { return k.kid }

// publicKeyAdapter реализует op.Key (JWKS).
type publicKeyAdapter struct {
	kid string
	alg jose.SignatureAlgorithm
	key *rsa.PublicKey
}

func (k *publicKeyAdapter) ID() string                         { return k.kid }
func (k *publicKeyAdapter) Algorithm() jose.SignatureAlgorithm { return k.alg }
func (k *publicKeyAdapter) Use() string                        { return "sig" }
func (k *publicKeyAdapter) Key() any                           { return k.key }

var (
	_ op.SigningKey = (*signingKeyAdapter)(nil)
	_ op.Key        = (*publicKeyAdapter)(nil)
)

func signingKeyAAD(kid string) (AAD, error) {
	aad, err := crypto.NewPurposeAAD("signing-key:" + kid)
	if err != nil {
		return "", err
	}
	return AAD(aad), nil
}

// EnsureSigningKey гарантирует наличие активного ключа подписи, проверяет
// возможность его расшифровки текущим keyring (вызывается на старте из
// NewProvider), прогревает кэш активного ключа и сбрасывает кэш KeySet.
func (s *Storage) EnsureSigningKey(ctx context.Context) error {
	key, err := s.ensureActiveSigningKey(ctx)
	if err != nil {
		return err
	}
	priv, err := s.parseSigningKey(key)
	if err != nil {
		return err
	}
	adapter := &signingKeyAdapter{kid: key.KID, alg: jose.SignatureAlgorithm(key.Alg), key: priv}
	s.cacheSigningKeyOnEnsure(adapter, key.ExpiresAt)
	return nil
}

func (s *Storage) cacheSigningKeyOnEnsure(adapter *signingKeyAdapter, keyExpiresAt time.Time) {
	until := s.cfg.now().Add(s.cfg.keyCacheTTL)
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	s.cachedSigningKey = adapter
	s.cachedSigningKeyExp = keyExpiresAt
	s.cachedSigningUntil = until
	s.signingKeyVersion++
	s.cachedKeySet = nil
	s.cachedKeySetUntil = time.Time{}
	s.keySetVersion++
}

func (s *Storage) cacheSigningKeyOnLookup(adapter *signingKeyAdapter, keyExpiresAt time.Time, expectedVer uint64) {
	until := s.cfg.now().Add(s.cfg.keyCacheTTL)
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	// Если параллельно уже записали другой, более свежий ключ — не перезатираем кэш старым.
	if s.signingKeyVersion != expectedVer &&
		s.cachedSigningKey != nil &&
		s.cachedSigningKey.kid != adapter.kid &&
		!keyExpiresAt.After(s.cachedSigningKeyExp) {
		return
	}
	kidChanged := s.cachedSigningKey == nil || s.cachedSigningKey.kid != adapter.kid
	s.cachedSigningKey = adapter
	s.cachedSigningKeyExp = keyExpiresAt
	s.cachedSigningUntil = until
	s.signingKeyVersion++
	if kidChanged {
		s.cachedKeySet = nil
		s.cachedKeySetUntil = time.Time{}
		s.keySetVersion++
	}
}

func (s *Storage) signingKeyRotationOverlap() time.Duration {
	overlap := max(s.cfg.accessTTL, s.cfg.idTokenTTL)
	if overlap < 24*time.Hour {
		overlap = 24 * time.Hour
	}
	if half := s.cfg.keyTTL / 2; overlap > half {
		overlap = half
	}
	return overlap
}

func (s *Storage) ensureActiveSigningKey(ctx context.Context) (store.SigningKey, error) {
	if rotator, ok := s.cfg.cfg.Keys.(store.SigningKeyRotator); ok {
		key, err := rotator.EnsureOrRotateSigningKey(ctx, s.signingKeyRotationOverlap(), s.generateSigningKeyCandidate)
		if err != nil {
			return store.SigningKey{}, fmt.Errorf("oidc: ensure/rotate signing key: %w", err)
		}
		return key, nil
	}
	key, err := s.cfg.cfg.Keys.ActiveSigningKey(ctx)
	if err == nil {
		if key.ExpiresAt.Sub(s.cfg.now()) > s.signingKeyRotationOverlap() {
			return key, nil
		}
		// ErrNotFound в fallback-ветке означает, что конкурентный процесс уже
		// перевёл этот ключ в retired; переходим к EnsureActiveSigningKey,
		// чтобы подхватить ключ победителя гонки.
		if err := s.cfg.cfg.Keys.RetireSigningKey(ctx, key.KID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return store.SigningKey{}, fmt.Errorf("oidc: retire signing key: %w", err)
		}
	} else if !errors.Is(err, store.ErrNoActiveKey) {
		return store.SigningKey{}, fmt.Errorf("oidc: active signing key: %w", err)
	}
	candidate, err := s.generateSigningKeyCandidate()
	if err != nil {
		return store.SigningKey{}, err
	}
	created, err := s.cfg.cfg.Keys.EnsureActiveSigningKey(ctx, candidate)
	if err != nil {
		return store.SigningKey{}, fmt.Errorf("oidc: ensure signing key: %w", err)
	}
	return created, nil
}

func (s *Storage) generateSigningKeyCandidate() (store.NewSigningKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, s.cfg.keyBits)
	if err != nil {
		return store.NewSigningKey{}, fmt.Errorf("oidc: generate signing key: %w", err)
	}
	kidBytes := make([]byte, 16)
	if _, err := rand.Read(kidBytes); err != nil {
		return store.NewSigningKey{}, fmt.Errorf("oidc: signing key kid entropy: %w", err)
	}
	kid := hex.EncodeToString(kidBytes)

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return store.NewSigningKey{}, fmt.Errorf("oidc: marshal signing key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return store.NewSigningKey{}, fmt.Errorf("oidc: marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	aad, err := signingKeyAAD(kid)
	if err != nil {
		return store.NewSigningKey{}, fmt.Errorf("oidc: signing key aad: %w", err)
	}
	enc, err := s.cfg.cfg.Keyring.Encrypt(PurposeSigningKey, aad, privPEM)
	if err != nil {
		return store.NewSigningKey{}, fmt.Errorf("oidc: encrypt signing key: %w", err)
	}
	now := s.cfg.now()
	return store.NewSigningKey{
		KID:           kid,
		Alg:           defaultAccessSigningAlg,
		Status:        "active",
		NotBefore:     now.Add(-time.Minute), // допуск на расхождение часов при старте
		ExpiresAt:     now.Add(s.cfg.keyTTL),
		PublicKey:     string(pubPEM),
		PrivateKeyEnc: enc,
	}, nil
}

func (s *Storage) parseSigningKey(key store.SigningKey) (*rsa.PrivateKey, error) {
	if key.Alg != defaultAccessSigningAlg {
		return nil, fmt.Errorf("oidc: unsupported signing alg %q (pinned RS256)", key.Alg)
	}
	aad, err := signingKeyAAD(key.KID)
	if err != nil {
		return nil, fmt.Errorf("oidc: signing key aad: %w", err)
	}
	pt, err := s.cfg.cfg.Keyring.Decrypt(PurposeSigningKey, aad, key.PrivateKeyEnc)
	if err != nil {
		return nil, fmt.Errorf("oidc: decrypt signing key %q: %w", key.KID, err)
	}
	block, _ := pem.Decode(pt)
	if block == nil {
		return nil, fmt.Errorf("oidc: signing key %q: not PEM", key.KID)
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		priv, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("oidc: signing key %q: not RSA", key.KID)
		}
		return priv, nil
	}
	priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("oidc: signing key %q: parse: %w", key.KID, err)
	}
	return priv, nil
}

func parsePublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("oidc: public key: not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("oidc: public key: parse: %w", err)
	}
	pub, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("oidc: public key: not RSA")
	}
	return pub, nil
}
