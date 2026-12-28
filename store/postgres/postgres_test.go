// Юнит-тесты без БД: компиляция XML-мапперов и резолв всех операторов,
// детерминизм хэширования токенов, дефолты пула.
package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/go-juicedev/juice"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mastererik/goauth/store"
)

// Мапперы обязаны компилироваться, а каждый канонический идентификатор
// из кода — резолвиться в оператор (опечатка в namespace/id ломает
// рантайм молча, ловим здесь).
func TestMappersCompile(t *testing.T) {
	conf, err := newMapperConfig()
	if err != nil {
		t.Fatalf("newMapperConfig: %v", err)
	}
	ids := []string{
		stUserBySub, stUserByEmail, stUserById, stCreateUser,
		stSetEmailVerified, stSetUserVerifiedEmail, stUpdatePasswordHash, stClaimUnverifiedUser, stSoftDeleteUser,
		stTOTPRegisterFailure, stTOTPClearFailures, stTOTPUpdateTimestep,
		stTOTPSetSecret, stTOTPEnable, stTOTPDisable, stBackupCodeConsume, stBackupCodeInsert,
		stBackupCodeDeleteByUser,
		stEmailTokenInsert, stEmailTokenConsume, stEmailTokenRevokeByUser, stEmailTokenCleanup,
		stSessionInsert, stSessionByTokenHash, stSessionRotate,
		stSessionDeleteByUser, stSessionCleanup,
		stRefreshInsert, stRefreshByHashLock, stRefreshMarkReplaced,
		stRefreshRevokeByHash, stRefreshRevokeFamily, stRefreshRevokeByUser,
		stRefreshCleanup,
		stClientByID, stClientUpsert, stSigningKeyActive, stSigningKeys, stSigningKeyInsert,
		stSigningKeyLock, stSigningKeyRetire, stSigningKeyRetireExpired,
		stAuthCodeInsert, stAuthCodeConsume, stAuthCodeCleanup,
		stStateInsert, stStateConsume, stStateCleanup,
		stStateUpsert, stStateGet, stStateDelete, stStateDeleteBySubject,
		stStateDeleteByFamily, stStateCleanupUpdated,
		stFederatedLink, stFederatedUser, stFederatedListByUser,
		stSessionTouch, stSessionRevokeByHash,
	}
	for _, id := range ids {
		if _, err := conf.Statement(juice.StatementID(id)); err != nil {
			t.Errorf("statement %q: %v", id, err)
		}
	}
}

// Дефолты пула — из плана: MaxConns 3, MinConns 0, MaxConnIdleTime 1m,
// HealthCheckPeriod 5m.
func TestPoolConfigDefaults(t *testing.T) {
	cfg := PoolConfig{}.withDefaults()
	if cfg.MaxConns != 3 {
		t.Errorf("MaxConns = %d, want 3", cfg.MaxConns)
	}
	if cfg.MinConns != 0 {
		t.Errorf("MinConns = %d, want 0", cfg.MinConns)
	}
	if cfg.MaxConnIdleTime != time.Minute {
		t.Errorf("MaxConnIdleTime = %v, want 1m", cfg.MaxConnIdleTime)
	}
	if cfg.HealthCheckPeriod != 5*time.Minute {
		t.Errorf("HealthCheckPeriod = %v, want 5m", cfg.HealthCheckPeriod)
	}
}

func TestApplyPoolConfigCacheCapacities(t *testing.T) {
	poolCfg, err := pgxpool.ParseConfig("postgres://user@localhost:5432/goauth")
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	applyPoolConfig(poolCfg, PoolConfig{}.withDefaults())
	if poolCfg.ConnConfig.StatementCacheCapacity != 64 {
		t.Errorf("StatementCacheCapacity = %d, want 64", poolCfg.ConnConfig.StatementCacheCapacity)
	}
	if poolCfg.ConnConfig.DescriptionCacheCapacity != 64 {
		t.Errorf("DescriptionCacheCapacity = %d, want 64", poolCfg.ConnConfig.DescriptionCacheCapacity)
	}
}

func TestValidateSigningKeyCandidate(t *testing.T) {
	now := time.Now()
	valid := store.NewSigningKey{
		KID:           "k1",
		Alg:           "RS256",
		NotBefore:     now.Add(-time.Minute),
		ExpiresAt:     now.Add(time.Hour),
		PublicKey:     "pub",
		PrivateKeyEnc: []byte{1, 2, 3},
	}
	if err := validateSigningKeyCandidate(valid); err != nil {
		t.Fatalf("valid candidate rejected: %v", err)
	}
	cases := map[string]func(*store.NewSigningKey){
		"empty kid":            func(c *store.NewSigningKey) { c.KID = "" },
		"empty alg":            func(c *store.NewSigningKey) { c.Alg = "" },
		"empty public key":     func(c *store.NewSigningKey) { c.PublicKey = "" },
		"empty private key":    func(c *store.NewSigningKey) { c.PrivateKeyEnc = nil },
		"zero not_before":      func(c *store.NewSigningKey) { c.NotBefore = time.Time{} },
		"zero expires_at":      func(c *store.NewSigningKey) { c.ExpiresAt = time.Time{} },
		"expires <= notbefore": func(c *store.NewSigningKey) { c.ExpiresAt = c.NotBefore },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := valid
			mutate(&c)
			if err := validateSigningKeyCandidate(c); !errors.Is(err, store.ErrInvalidInput) {
				t.Errorf("%s: got err=%v, want ErrInvalidInput", name, err)
			}
		})
	}
}

// HashToken: детерминирован, разным токенам — разные хэши, длина 32.
func TestHashToken(t *testing.T) {
	a := store.HashToken("token-a")
	b := store.HashToken("token-a")
	c := store.HashToken("token-b")
	if string(a) != string(b) {
		t.Error("hash is not deterministic")
	}
	if string(a) == string(c) {
		t.Error("collision for different tokens")
	}
	if len(a) != 32 {
		t.Errorf("len = %d, want 32", len(a))
	}
}
