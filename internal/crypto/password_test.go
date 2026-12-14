package crypto

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// testParams — дешёвые параметры для тестов (не для продакшена).
func testParams() PasswordParams {
	return PasswordParams{Memory: 256, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}
}

func newTestHasher(t *testing.T, p PasswordParams, cap int) *PasswordHasher {
	t.Helper()
	h, err := NewPasswordHasher(p, cap)
	if err != nil {
		t.Fatalf("NewPasswordHasher: %v", err)
	}
	return h
}

func TestPasswordRoundtrip(t *testing.T) {
	h := newTestHasher(t, testParams(), 2)
	ctx := context.Background()
	phc, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=256,t=1,p=1$") {
		t.Fatalf("unexpected PHC: %s", phc)
	}
	ok, err := h.Verify(ctx, phc, "correct horse battery staple")
	if err != nil || !ok {
		t.Fatalf("Verify correct = %v, %v; want true, nil", ok, err)
	}
	ok, err = h.Verify(ctx, phc, "wrong")
	if err != nil || ok {
		t.Fatalf("Verify wrong = %v, %v; want false, nil", ok, err)
	}
	// Разные соли => разные строки для одного пароля.
	phc2, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Hash#2: %v", err)
	}
	if phc == phc2 {
		t.Fatal("two hashes of same password must differ (salt)")
	}
}

func TestPasswordLengthLimitAndEmpty(t *testing.T) {
	h := newTestHasher(t, testParams(), 1)
	ctx := context.Background()
	if _, err := h.Hash(ctx, strings.Repeat("a", 257)); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("257 bytes: err=%v, want ErrPasswordTooLong", err)
	}
	if _, err := h.Hash(ctx, ""); !errors.Is(err, ErrEmptyPassword) {
		t.Fatalf("empty: err=%v, want ErrEmptyPassword", err)
	}
	// Граница 256 байт допустима.
	phc, err := h.Hash(ctx, strings.Repeat("a", 256))
	if err != nil {
		t.Fatalf("256 bytes: %v", err)
	}
	if _, err := h.Verify(ctx, phc, strings.Repeat("a", 257)); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("verify 257: err=%v", err)
	}
}

func TestParsePasswordHashInvalid(t *testing.T) {
	cases := map[string]string{
		"empty":       "",
		"garbage":     "not-a-phc",
		"wrong algo":  "$argon2i$v=19$m=256,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"wrong ver":   "$argon2id$v=16$m=256,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"bad base64":  "$argon2id$v=19$m=256,t=1,p=1$!!!$!!!",
		"missing t":   "$argon2id$v=19$m=256,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"unknown par": "$argon2id$v=19$m=256,t=1,p=1,x=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"dup param":   "$argon2id$v=19$m=256,m=256,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"neg param":   "$argon2id$v=19$m=-1,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"bad int":     "$argon2id$v=19$m=abc,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"p too large": "$argon2id$v=19$m=99999,t=1,p=999$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"zero iter":   "$argon2id$v=19$m=256,t=0,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"short salt":  "$argon2id$v=19$m=256,t=1,p=1$c2FsdA$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"short key":   "$argon2id$v=19$m=256,t=1,p=1$c2FsdHNhbHRzYWx0$AAAAAAAAAAA",
		"mem too low": "$argon2id$v=19$m=4,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"extra parts": "$argon2id$v=19$m=256,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0$extra",
		"missing v":   "$argon2id$m=256,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0$",
		"bad v int":   "$argon2id$v=x$m=256,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"missing eq":  "$argon2id$v=19$m256,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"m too large": "$argon2id$v=19$m=1048577,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"m u32 ovf":   "$argon2id$v=19$m=4294967552,t=1,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"t too large": "$argon2id$v=19$m=256,t=65,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
		"t u32 ovf":   "$argon2id$v=19$m=256,t=4294967297,p=1$c2FsdHNhbHRzYWx0$c2FsdHNhbHRzYWx0c2FsdHNhbHRzYWx0",
	}
	for name, phc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePasswordHash(phc); !errors.Is(err, ErrInvalidPasswordHash) {
				t.Fatalf("err=%v, want ErrInvalidPasswordHash", err)
			}
		})
	}
}

func TestNewPasswordHasherInvalidParams(t *testing.T) {
	base := testParams()
	cases := []PasswordParams{
		{Memory: 256, Iterations: 0, Parallelism: 1, SaltLen: 16, KeyLen: 32},
		{Memory: 256, Iterations: 1, Parallelism: 0, SaltLen: 16, KeyLen: 32},
		{Memory: 4, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32},
		{Memory: 256, Iterations: 1, Parallelism: 1, SaltLen: 4, KeyLen: 32},
		{Memory: 256, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 8},
		base, // cap=0 ниже ловится отдельно
	}
	for i, p := range cases[:len(cases)-1] {
		if _, err := NewPasswordHasher(p, 2); !errors.Is(err, ErrInvalidPasswordParams) {
			t.Fatalf("case %d: err=%v, want ErrInvalidPasswordParams", i, err)
		}
	}
	if _, err := NewPasswordHasher(base, 0); !errors.Is(err, ErrInvalidPasswordParams) {
		t.Fatalf("cap=0: err=%v", err)
	}
}

func TestNeedsRehashAndVerifyWithRehash(t *testing.T) {
	ctx := context.Background()
	oldP := testParams()
	newP := testParams()
	newP.Memory = 512
	newP.Iterations = 2

	oldH := newTestHasher(t, oldP, 2)
	phc, err := oldH.Hash(ctx, "hunter2")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	newH := newTestHasher(t, newP, 2)
	if oldH.NeedsRehash(phc) {
		t.Fatal("same params must not need rehash")
	}
	if !newH.NeedsRehash(phc) {
		t.Fatal("changed params must need rehash")
	}
	if !newH.NeedsRehash("garbage") {
		t.Fatal("invalid PHC treated as needing rehash")
	}
	// VerifyWithRehash: ok + новая строка с новыми параметрами.
	ok, newPHC, err := newH.VerifyWithRehash(ctx, phc, "hunter2")
	if err != nil || !ok || newPHC == "" {
		t.Fatalf("VerifyWithRehash = %v %q %v", ok, newPHC, err)
	}
	parsed, err := ParsePasswordHash(newPHC)
	if err != nil {
		t.Fatalf("parse new: %v", err)
	}
	if parsed.Params.Memory != 512 || parsed.Params.Iterations != 2 {
		t.Fatalf("new params = %+v", parsed.Params)
	}
	if newH.NeedsRehash(newPHC) {
		t.Fatal("new PHC must not need rehash")
	}
	// Без устаревания newPHC пуста.
	ok, newPHC, err = newH.VerifyWithRehash(ctx, newPHC, "hunter2")
	if err != nil || !ok || newPHC != "" {
		t.Fatalf("fresh VerifyWithRehash = %v %q %v", ok, newPHC, err)
	}
	// Неверный пароль: ok=false, rehash нет.
	ok, newPHC, err = newH.VerifyWithRehash(ctx, phc, "wrong")
	if err != nil || ok || newPHC != "" {
		t.Fatalf("wrong VerifyWithRehash = %v %q %v", ok, newPHC, err)
	}
}

func TestDummyVerifyIndistinguishable(t *testing.T) {
	h := newTestHasher(t, testParams(), 2)
	ctx := context.Background()
	phc, err := h.Hash(ctx, "real-password")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	wrongOK, wrongErr := h.Verify(ctx, phc, "nope-nope")
	dummyOK, dummyErr := h.VerifyDummy(ctx, "nope-nope")
	if wrongOK != dummyOK || (wrongErr == nil) != (dummyErr == nil) {
		t.Fatalf("dummy (%v,%v) must match wrong-password (%v,%v)", dummyOK, dummyErr, wrongOK, wrongErr)
	}
	if _, err := ParsePasswordHash(h.DummyPHC()); err != nil {
		t.Fatalf("DummyPHC must parse: %v", err)
	}
	// DummyPHC несёт текущие параметры.
	p, err := ParsePasswordHash(h.DummyPHC())
	if err != nil || p.Params.Memory != testParams().Memory {
		t.Fatalf("dummy params = %+v err=%v", p.Params, err)
	}
}

func TestPasswordSemaphoreLimit(t *testing.T) {
	h := newTestHasher(t, testParams(), 2)
	var current, maxSeen atomic.Int64
	h.hook = func(delta int) {
		c := current.Add(int64(delta))
		for {
			m := maxSeen.Load()
			if c <= m || maxSeen.CompareAndSwap(m, c) {
				break
			}
		}
	}
	ctx := context.Background()
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := h.Hash(ctx, "parallel-password")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("parallel Hash: %v", err)
		}
	}
	if maxSeen.Load() > 2 {
		t.Fatalf("simultaneous argon2id = %d, want <= 2", maxSeen.Load())
	}
	if maxSeen.Load() == 0 {
		t.Fatal("hook never fired")
	}
	t.Logf("max simultaneous argon2id observed: %d (cap=2)", maxSeen.Load())
}

func TestPasswordSemaphoreContextCancel(t *testing.T) {
	h := newTestHasher(t, testParams(), 1)
	entered := make(chan struct{}, 1)
	var once sync.Once
	h.hook = func(delta int) {
		if delta > 0 {
			once.Do(func() { entered <- struct{}{} })
			// Первый захват держим подольше, чтобы второй запрос встал в очередь.
			time.Sleep(150 * time.Millisecond)
		}
	}
	ctx := context.Background()
	done := make(chan error, 1)
	go func() {
		_, err := h.Hash(ctx, "first-password")
		done <- err
	}()
	<-entered
	ctx2, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := h.Hash(ctx2, "second-password")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting Hash err=%v, want DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("cancel took %v, want prompt interruption", elapsed)
	}
	if err := <-done; err != nil {
		t.Fatalf("first Hash: %v", err)
	}
}

func TestVerifyInvalidPHC(t *testing.T) {
	h := newTestHasher(t, testParams(), 1)
	if _, err := h.Verify(context.Background(), "garbage", "pw"); !errors.Is(err, ErrInvalidPasswordHash) {
		t.Fatalf("err=%v, want ErrInvalidPasswordHash", err)
	}
}

// --- конверт ---------------------------------------------------------------

// testMasterKey — test-only фиктивный мастер-ключ (32 байта), не секрет.
var testMasterKey = []byte("test-only-master-key-32-bytes!!!")

func newTestKeyring(t *testing.T) *Keyring {
	t.Helper()
	kr, err := NewKeyring(map[string][]byte{
		"k1": append([]byte(nil), testMasterKey...),
		"k2": append([]byte(nil), testMasterKey...),
	}, "k1")
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	return kr
}

func TestEnvelopeRoundtripAndKeyIDRotation(t *testing.T) {
	kr := newTestKeyring(t)
	aad, err := NewRowAAD("users", "totp_secret_enc", 42)
	if err != nil {
		t.Fatalf("NewRowAAD: %v", err)
	}
	ct, err := kr.Encrypt(PurposeTOTP, aad, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if ct[0] != envelopeVersion {
		t.Fatal("version byte must be 1")
	}
	pt, err := kr.Decrypt(PurposeTOTP, aad, ct)
	if err != nil || string(pt) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Decrypt = %q, %v", pt, err)
	}
	// Ротация: k2 активен, старый конверт k1 всё ещё читается.
	kr2, err := NewKeyring(map[string][]byte{
		"k1": testMasterKey,
		"k2": append([]byte(nil), testMasterKey...),
	}, "k2")
	if err != nil {
		t.Fatalf("NewKeyring k2: %v", err)
	}
	pt, err = kr2.Decrypt(PurposeTOTP, aad, ct)
	if err != nil || string(pt) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Decrypt after rotation = %q, %v", pt, err)
	}
	ct2, err := kr2.Encrypt(PurposeTOTP, aad, []byte("x"))
	if err != nil {
		t.Fatalf("Encrypt k2: %v", err)
	}
	if string(ct2[3:5]) != "k2" {
		t.Fatalf("new envelope must carry active key id k2, got %q", ct2[3:5])
	}
}

func TestEnvelopeAADSubstitutionFails(t *testing.T) {
	kr := newTestKeyring(t)
	aad42, _ := NewRowAAD("users", "totp_secret_enc", 42)
	aad43, _ := NewRowAAD("users", "totp_secret_enc", 43)
	aadCol, _ := NewRowAAD("users", "password_hash", 42)
	ct, err := kr.Encrypt(PurposeTOTP, aad42, []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	for name, aad := range map[string]AAD{"other row": aad43, "other column": aadCol} {
		if _, err := kr.Decrypt(PurposeTOTP, aad, ct); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("%s: err=%v, want ErrDecrypt", name, err)
		}
	}
	// Другое назначение (HKDF info) — тоже отказ.
	if _, err := kr.Decrypt(PurposeSigningKey, aad42, ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong purpose: err=%v, want ErrDecrypt", err)
	}
	// Подмена байта шифртекста.
	tampered := append([]byte(nil), ct...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := kr.Decrypt(PurposeTOTP, aad42, tampered); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered: err=%v, want ErrDecrypt", err)
	}
}

func TestEnvelopeInvalidInputs(t *testing.T) {
	kr := newTestKeyring(t)
	aad, _ := NewRowAAD("users", "totp_secret_enc", 1)
	good, err := kr.Encrypt(PurposeTOTP, aad, []byte("s"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	cases := map[string]struct {
		env     []byte
		wantErr error
	}{
		"nil":          {nil, ErrInvalidEnvelope},
		"short":        {[]byte{1, 0}, ErrInvalidEnvelope},
		"bad version":  {append([]byte{9}, good[1:]...), ErrInvalidEnvelope},
		"zero key len": {[]byte{1, 0, 0, 1, 2, 3}, ErrInvalidEnvelope},
		"truncated":    {good[:len(good)-20], ErrDecrypt}, // заголовок цел, ct/tag биты -> GCM fail... либо truncated для_nonce
		"unknown key":  {func() []byte { b := append([]byte(nil), good...); b[3] = 'z'; b[4] = 'z'; return b }(), ErrUnknownKeyID},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := kr.Decrypt(PurposeTOTP, aad, tc.env)
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) && !errors.Is(err, ErrInvalidEnvelope) {
				t.Fatalf("err=%v, want %v", err, tc.wantErr)
			}
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
	// Пустое назначение.
	if _, err := kr.Encrypt("", aad, []byte("x")); err == nil {
		t.Fatal("empty purpose must fail")
	}
	if _, err := kr.Decrypt("", aad, good); err == nil {
		t.Fatal("empty purpose decrypt must fail")
	}
	// Неизвестный keyID оборачивается в ErrDecrypt и сохраняет ErrUnknownKeyID.
	unknownEnv := append([]byte(nil), good...)
	unknownEnv[3] = 'z'
	unknownEnv[4] = 'z'
	if _, err := kr.Decrypt(PurposeTOTP, aad, unknownEnv); !errors.Is(err, ErrDecrypt) || !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("unknown key err=%v, want both ErrDecrypt and ErrUnknownKeyID", err)
	}
}

func TestKeyringValidation(t *testing.T) {
	cases := []map[string][]byte{
		nil,
		{},
		{"k1": []byte("short")},
		{"bad|id": testMasterKey},
		{"": testMasterKey},
		{"k1": testMasterKey, "bad id": testMasterKey},
	}
	for i, keys := range cases {
		active := "k1"
		if _, err := NewKeyring(keys, active); !errors.Is(err, ErrInvalidKeyring) {
			t.Fatalf("case %d: err=%v, want ErrInvalidKeyring", i, err)
		}
	}
	if _, err := NewKeyring(map[string][]byte{"k1": testMasterKey}, "missing"); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("missing active: err=%v", err)
	}
	// Мутация исходного слайса не ломает keyring (копии).
	src := append([]byte(nil), testMasterKey...)
	kr, err := NewKeyring(map[string][]byte{"k1": src}, "k1")
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	src[0] = 'X'
	aad, _ := NewPurposeAAD(PurposeStateCookie)
	ct, err := kr.Encrypt(PurposeStateCookie, aad, []byte("payload"))
	if err != nil {
		t.Fatalf("Encrypt after src mutation: %v", err)
	}
	if _, err := kr.Decrypt(PurposeStateCookie, aad, ct); err != nil {
		t.Fatalf("Decrypt after src mutation: %v", err)
	}
}

func TestHKDFPurposeSeparation(t *testing.T) {
	kr := newTestKeyring(t)
	totpKey, err := kr.DeriveKey(PurposeTOTP, "k1")
	if err != nil {
		t.Fatalf("DeriveKey totp: %v", err)
	}
	signKey, err := kr.DeriveKey(PurposeSigningKey, "k1")
	if err != nil {
		t.Fatalf("DeriveKey signing: %v", err)
	}
	if string(totpKey) == string(signKey) {
		t.Fatal("different purposes must derive different keys")
	}
	again, err := kr.DeriveKey(PurposeTOTP, "k1")
	if err != nil || string(again) != string(totpKey) {
		t.Fatalf("derive must be deterministic: %v", err)
	}
	if _, err := kr.DeriveKey(PurposeTOTP, "nope"); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("unknown kid: err=%v", err)
	}
	if _, err := kr.DeriveKey("", "k1"); !errors.Is(err, ErrInvalidKeyring) {
		t.Fatalf("empty purpose: err=%v", err)
	}
	if kr.ActiveKeyID() != "k1" {
		t.Fatalf("active = %q", kr.ActiveKeyID())
	}
}

func TestAADConstructors(t *testing.T) {
	aad, err := NewRowAAD("signing_keys", "private_key_enc", 7)
	if err != nil || string(aad) != "signing_keys|private_key_enc|7" {
		t.Fatalf("row AAD = %q err=%v", aad, err)
	}
	p, err := NewPurposeAAD(PurposeStateCookie)
	if err != nil || string(p) != "purpose:state-cookie" {
		t.Fatalf("purpose AAD = %q err=%v", p, err)
	}
	for _, tc := range []struct{ table, col string }{{"", "c"}, {"t", ""}, {"t|x", "c"}, {"t", "c|x"}} {
		if _, err := NewRowAAD(tc.table, tc.col, 1); !errors.Is(err, ErrInvalidAAD) {
			t.Fatalf("NewRowAAD(%q,%q): err=%v", tc.table, tc.col, err)
		}
	}
	if _, err := NewPurposeAAD(""); !errors.Is(err, ErrInvalidAAD) {
		t.Fatalf("empty purpose AAD: err=%v", err)
	}
	if _, err := NewPurposeAAD("a|b"); !errors.Is(err, ErrInvalidAAD) {
		t.Fatalf("pipe purpose AAD: err=%v", err)
	}
}

func TestRandomHelpers(t *testing.T) {
	a, err := RandomBytes(16)
	if err != nil || len(a) != 16 {
		t.Fatalf("RandomBytes = %v bytes err=%v", len(a), err)
	}
	if _, err := RandomBytes(0); err == nil {
		t.Fatal("RandomBytes(0) must fail")
	}
	t1, err := RandomToken(32)
	if err != nil || t1 == "" || strings.ContainsAny(t1, "+/=") {
		t.Fatalf("RandomToken = %q err=%v", t1, err)
	}
	t2, err := RandomToken(32)
	if err != nil || t1 == t2 {
		t.Fatalf("tokens must differ: %v", err)
	}
	if _, err := RandomToken(-1); err == nil {
		t.Fatal("RandomToken(-1) must fail")
	}
}

func TestDefaultsAndCancelledContext(t *testing.T) {
	p := DefaultPasswordParams()
	if p.SaltLen != 16 || p.KeyLen != 32 || p.Parallelism != 1 || p.Memory == 0 {
		t.Fatalf("defaults = %+v", p)
	}
	h, err := NewPasswordHasher(p, 2)
	if err != nil {
		t.Fatalf("NewPasswordHasher(defaults): %v", err)
	}
	if h.Params() != p {
		t.Fatalf("Params() = %+v", h.Params())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Hash(ctx, "pw"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Hash: %v", err)
	}
	cheap := newTestHasher(t, testParams(), 1)
	phc, err := cheap.Hash(context.Background(), "pw")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if _, err := cheap.Verify(ctx, phc, "pw"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Verify: %v", err)
	}
	// VerifyWithRehash с отменённым контекстом на rehash-пути не маскируется.
	// (Verify упадёт первым — ошибка пробрасывается как есть.)
	if _, _, err := cheap.VerifyWithRehash(ctx, phc, "pw"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled VerifyWithRehash: %v", err)
	}
}
