package totp

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mastererik/goauth/store"
)

// fakeTotpStore — in-memory TotpStore с семантикой SQL-мапперов postgres:
// инкремент (не растёт под lockout), lockout на лимите, anti-replay по шагу.
type fakeTotpStore struct {
	mu        sync.Mutex
	enabled   bool
	secretEnc []byte
	lastStep  int64
	failures  int
	locked    *time.Time
	backup    map[string]bool // заменённый набор хэшей (этап 4)

	failErr       error // если задан — RegisterTOTPFailure падает
	updateStepErr error
	enableErr     error
	clearErr      error
}

func (f *fakeTotpStore) RegisterTOTPFailure(_ context.Context, _ int64, maxAttempts int, lockout time.Duration) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return false, f.failErr
	}
	now := time.Now()
	if f.locked != nil && f.locked.After(now) {
		return true, nil
	}
	if f.locked != nil {
		f.failures = 1
		f.locked = nil
	} else {
		f.failures++
	}
	if f.failures >= maxAttempts {
		u := now.Add(lockout)
		f.locked = &u
		return true, nil
	}
	return false, nil
}

func (f *fakeTotpStore) ClearTOTPFailures(_ context.Context, _ int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clearErr != nil {
		return f.clearErr
	}
	f.failures = 0
	f.locked = nil
	return nil
}

func (f *fakeTotpStore) UpdateTOTPLastTimestep(_ context.Context, _ int64, timestep int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateStepErr != nil {
		return f.updateStepErr
	}
	if timestep <= f.lastStep {
		return store.ErrTOTPReplay
	}
	f.lastStep = timestep
	return nil
}

func (f *fakeTotpStore) SetTOTPSecret(_ context.Context, _ int64, secretEnc []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secretEnc = append([]byte(nil), secretEnc...)
	return nil
}

func (f *fakeTotpStore) EnableTOTP(_ context.Context, _ int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.enableErr != nil {
		return f.enableErr
	}
	f.enabled = true
	return nil
}

// SetBackupCodeHashes — этап 4: атомарная замена набора (интерфейс store.TotpStore).
func (f *fakeTotpStore) SetBackupCodeHashes(_ context.Context, _ int64, hashes [][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backup = map[string]bool{}
	for _, h := range hashes {
		f.backup[string(h)] = true
	}
	return nil
}

// fakeBackupStore — одноразовое погашение хэшей резервных кодов.
type fakeBackupStore struct {
	mu     sync.Mutex
	hashes map[string]bool // hex-ключ -> ещё не погашен
}

func newFakeBackupStore(codes []string) *fakeBackupStore {
	f := &fakeBackupStore{hashes: map[string]bool{}}
	for _, c := range codes {
		f.hashes[string(BackupCodeHash(c))] = true
	}
	return f
}

func (f *fakeBackupStore) ConsumeBackupCode(_ context.Context, _ int64, codeHash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := string(codeHash)
	if f.hashes[key] {
		delete(f.hashes, key)
		return nil
	}
	return store.ErrNotFound
}

const testSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP" // base32, test-only

var testNow = time.Unix(1_700_000_000, 0).UTC()

func enabledUser() store.User {
	return store.User{ID: 42, TotpEnabled: true, TotpSecretEnc: []byte("enc")}
}

func newTestService(t *testing.T, f *fakeTotpStore, b BackupCodeStore) *Service {
	t.Helper()
	s, err := NewService(f, b, DefaultPolicy())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	s.now = func() time.Time { return testNow }
	return s
}

func codeNow(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, err := CodeAt(secret, Timestep(at))
	if err != nil {
		t.Fatalf("CodeAt: %v", err)
	}
	return c
}

func TestGenerateSecretShape(t *testing.T) {
	secret, url, err := GenerateSecret("goAuth", "user@example.com")
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	if secret == "" || !strings.Contains(url, secret) {
		t.Fatalf("url must embed secret: %q", url)
	}
	if !strings.HasPrefix(url, "otpauth://totp/") || !strings.Contains(url, "period=30") {
		t.Fatalf("unexpected url: %q", url)
	}
	// Секрет валиден для Match.
	if _, ok := Match(secret, codeNow(t, secret, testNow), testNow); !ok {
		t.Fatal("generated secret must match its codes")
	}
}

func TestMatchSkewAndInvalid(t *testing.T) {
	step := Timestep(testNow)
	for _, delta := range []int64{-1, 0, 1} {
		c, err := CodeAt(testSecret, step+delta)
		if err != nil {
			t.Fatalf("CodeAt: %v", err)
		}
		got, ok := Match(testSecret, c, testNow)
		if !ok || got != step+delta {
			t.Fatalf("delta %d: got (%d,%v)", delta, got, ok)
		}
	}
	far, _ := CodeAt(testSecret, step+5)
	if _, ok := Match(testSecret, far, testNow); ok {
		t.Fatal("step+5 must not match (skew ±1)")
	}
	// Формат: пробелы допустимы, прочее — нет.
	c, _ := CodeAt(testSecret, step)
	spaced := c[:3] + " " + c[3:]
	if _, ok := Match(testSecret, spaced, testNow); !ok {
		t.Fatal("spaced code must match")
	}
	for name, code := range map[string]string{"short": "12345", "letters": "abcdef", "empty": "", "long": "1234567"} {
		if _, ok := Match(testSecret, code, testNow); ok {
			t.Fatalf("%s must not match", name)
		}
	}
	if _, ok := Match("", c, testNow); ok {
		t.Fatal("empty secret must not match")
	}
	if _, ok := Match("!!!not-base32!!!", c, testNow); ok {
		t.Fatal("invalid secret must not match")
	}
	if _, err := CodeAt(testSecret, -1); err == nil {
		t.Fatal("negative counter must fail")
	}
	if _, err := CodeAt("!!!", step); err == nil {
		t.Fatal("invalid secret CodeAt must fail")
	}
}

func TestFailureNextPure(t *testing.T) {
	p := DefaultPolicy()
	s := State{}
	for i := 1; i <= 4; i++ {
		var locked bool
		s, locked = FailureNext(s, testNow, p)
		if locked || s.FailedAttempts != i {
			t.Fatalf("i=%d state=%+v locked=%v", i, s, locked)
		}
	}
	s, locked := FailureNext(s, testNow, p)
	if !locked || s.FailedAttempts != 5 || s.LockedUntil == nil || !s.LockedUntil.Equal(testNow.Add(15*time.Minute)) {
		t.Fatalf("5th failure: %+v locked=%v", s, locked)
	}
	// Под lockout счётчик не растёт.
	s2, locked2 := FailureNext(s, testNow.Add(time.Minute), p)
	if !locked2 || s2.FailedAttempts != 5 {
		t.Fatalf("under lockout: %+v %v", s2, locked2)
	}
	// После истечения lockout (включая точную границу LockedUntil == now):
	// счётчик сбрасывается в 1, LockedUntil в nil, начинается новый цикл.
	if s.Locked(testNow.Add(15 * time.Minute)) {
		t.Fatal("lockout must expire at exact boundary")
	}
	if s.Locked(testNow.Add(16 * time.Minute)) {
		t.Fatal("lockout must expire")
	}
	if !s.Locked(testNow) || !s.Locked(testNow.Add(14*time.Minute)) {
		t.Fatal("lockout must be active")
	}
	afterExpiry := testNow.Add(15 * time.Minute)
	s3, locked3 := FailureNext(s, afterExpiry, p)
	if locked3 || s3.FailedAttempts != 1 || s3.LockedUntil != nil {
		t.Fatalf("first failure after lockout expiry: %+v locked=%v, want attempts=1 lockedUntil=nil locked=false", s3, locked3)
	}
	// Следующие 3 неудачи доводят до 4 без блокировки, 5-я снова блокирует.
	cur := s3
	for i := 2; i <= 4; i++ {
		var l bool
		cur, l = FailureNext(cur, afterExpiry, p)
		if l || cur.FailedAttempts != i || cur.LockedUntil != nil {
			t.Fatalf("second cycle i=%d: %+v locked=%v", i, cur, l)
		}
	}
	cur, lockedFinal := FailureNext(cur, afterExpiry, p)
	if !lockedFinal || cur.FailedAttempts != 5 || cur.LockedUntil == nil || !cur.LockedUntil.Equal(afterExpiry.Add(15*time.Minute)) {
		t.Fatalf("second cycle 5th failure: %+v locked=%v", cur, lockedFinal)
	}

	// Граничный случай MaxFailedAttempts <= 1: после истечения сразу новая блокировка.
	p1 := Policy{MaxFailedAttempts: 1, Lockout: 5 * time.Minute}
	one, l1 := FailureNext(State{}, testNow, p1)
	if !l1 || one.FailedAttempts != 1 || one.LockedUntil == nil {
		t.Fatalf("maxAttempts=1 initial: %+v locked=%v", one, l1)
	}
	t2 := testNow.Add(5 * time.Minute)
	oneAfter, l2 := FailureNext(one, t2, p1)
	if !l2 || oneAfter.FailedAttempts != 1 || oneAfter.LockedUntil == nil || !oneAfter.LockedUntil.Equal(t2.Add(5*time.Minute)) {
		t.Fatalf("maxAttempts=1 after expiry: %+v locked=%v", oneAfter, l2)
	}
}

func TestStateFromUser(t *testing.T) {
	u := enabledUser()
	u.TotpLastTimestep = 123
	u.TotpFailedAttempts = 2
	st := StateFromUser(u)
	if !st.Enabled || st.LastTimestep != 123 || st.FailedAttempts != 2 || st.Locked(testNow) {
		t.Fatalf("state = %+v", st)
	}
}

func TestNewServiceInvalid(t *testing.T) {
	if _, err := NewService(nil, nil, DefaultPolicy()); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("nil store: %v", err)
	}
	f := &fakeTotpStore{}
	if _, err := NewService(f, nil, Policy{MaxFailedAttempts: 0, Lockout: time.Minute}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("zero attempts: %v", err)
	}
	if _, err := NewService(f, nil, Policy{MaxFailedAttempts: 5, Lockout: 0}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("zero lockout: %v", err)
	}
}

func TestVerifyCodeSuccessAndReplay(t *testing.T) {
	f := &fakeTotpStore{failures: 2}
	s := newTestService(t, f, nil)
	u := enabledUser()
	code := codeNow(t, testSecret, testNow)
	if err := s.VerifyCode(context.Background(), u, testSecret, code); err != nil {
		t.Fatalf("VerifyCode ok case: %v", err)
	}
	if f.lastStep != Timestep(testNow) || f.failures != 0 {
		t.Fatalf("store state step=%d failures=%d", f.lastStep, f.failures)
	}
	// Тот же код со свежим снимком (lastStep продвинут) — replay.
	u2 := u
	u2.TotpLastTimestep = f.lastStep
	if err := s.VerifyCode(context.Background(), u2, testSecret, code); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay (snapshot): %v", err)
	}
	// Тот же код с устаревшим снимком — replay от атомарного store.
	if err := s.VerifyCode(context.Background(), u, testSecret, code); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay (atomic): %v", err)
	}
	// Replay не инкрементит неудачи.
	if f.failures != 0 {
		t.Fatalf("replay must not count as failure, failures=%d", f.failures)
	}
}

func TestVerifyCodeGuards(t *testing.T) {
	f := &fakeTotpStore{}
	s := newTestService(t, f, nil)
	ctx := context.Background()
	u := enabledUser()
	// Не включён (pending).
	pending := enabledUser()
	pending.TotpEnabled = false
	if err := s.VerifyCode(ctx, pending, testSecret, codeNow(t, testSecret, testNow)); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("pending: %v", err)
	}
	// Нет секрета.
	if err := s.VerifyCode(ctx, u, "", "123456"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("no secret: %v", err)
	}
	// Lockout на снимке: даже верный код отклоняется.
	lockedUntil := testNow.Add(10 * time.Minute)
	lockedUser := u
	lockedUser.TotpLockedUntil = &lockedUntil
	if err := s.VerifyCode(ctx, lockedUser, testSecret, codeNow(t, testSecret, testNow)); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
}

func TestVerifyCodeLockoutAfterFailures(t *testing.T) {
	f := &fakeTotpStore{}
	s := newTestService(t, f, nil)
	ctx := context.Background()
	u := enabledUser()
	for i := 1; i <= 4; i++ {
		if err := s.VerifyCode(ctx, u, testSecret, "000000"); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("failure %d: %v, want ErrInvalidCode", i, err)
		}
	}
	if err := s.VerifyCode(ctx, u, testSecret, "000000"); !errors.Is(err, ErrLocked) {
		t.Fatalf("5th failure: %v, want ErrLocked", err)
	}
	// Под lockout верный код тоже не проходит (снимок с lockedUntil).
	lockedUser := u
	lockedUser.TotpLockedUntil = f.locked
	if err := s.VerifyCode(ctx, lockedUser, testSecret, codeNow(t, testSecret, testNow)); !errors.Is(err, ErrLocked) {
		t.Fatalf("while locked: %v", err)
	}
}

func TestConfirmEnrollment(t *testing.T) {
	f := &fakeTotpStore{}
	s := newTestService(t, f, nil)
	ctx := context.Background()
	pending := store.User{ID: 7, TotpEnabled: false}
	// Неверный подтверждающий код — неудача, не активирует.
	if err := s.ConfirmEnrollment(ctx, pending, testSecret, "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong confirm: %v", err)
	}
	if f.enabled {
		t.Fatal("pending must stay inactive after wrong code")
	}
	// Верный код активирует и продвигает шаг.
	if err := s.ConfirmEnrollment(ctx, pending, testSecret, codeNow(t, testSecret, testNow)); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	if !f.enabled || f.lastStep != Timestep(testNow) || f.failures != 0 {
		t.Fatalf("after confirm enabled=%v step=%d failures=%d", f.enabled, f.lastStep, f.failures)
	}
	// Повторное подтверждение включённого — ErrAlreadyEnabled.
	if err := s.ConfirmEnrollment(ctx, enabledUser(), testSecret, codeNow(t, testSecret, testNow)); !errors.Is(err, ErrAlreadyEnabled) {
		t.Fatalf("already enabled: %v", err)
	}
	// Без секрета.
	if err := s.ConfirmEnrollment(ctx, pending, "", "123456"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("no secret confirm: %v", err)
	}
	// Replay шага при подтверждении.
	stale := pending
	stale.TotpLastTimestep = Timestep(testNow)
	if err := s.ConfirmEnrollment(ctx, stale, testSecret, codeNow(t, testSecret, testNow)); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay confirm: %v", err)
	}
}

func TestStoreErrorPropagation(t *testing.T) {
	ctx := context.Background()
	u := enabledUser()
	code := codeNow(t, testSecret, testNow)

	f1 := &fakeTotpStore{failErr: errors.New("db down")}
	s1 := newTestService(t, f1, nil)
	if err := s1.VerifyCode(ctx, u, testSecret, "000000"); err == nil || errors.Is(err, ErrInvalidCode) {
		t.Fatalf("register failure err must wrap store err, got %v", err)
	}

	f2 := &fakeTotpStore{updateStepErr: errors.New("db down")}
	s2 := newTestService(t, f2, nil)
	if err := s2.VerifyCode(ctx, u, testSecret, code); err == nil || errors.Is(err, ErrReplay) {
		t.Fatalf("update timestep err must wrap, got %v", err)
	}

	f3 := &fakeTotpStore{clearErr: errors.New("db down")}
	s3 := newTestService(t, f3, nil)
	if err := s3.VerifyCode(ctx, u, testSecret, code); err == nil {
		t.Fatal("clear failures err must propagate")
	}

	f4 := &fakeTotpStore{enableErr: errors.New("db down")}
	s4 := newTestService(t, f4, nil)
	pending := store.User{ID: 9}
	if err := s4.ConfirmEnrollment(ctx, pending, testSecret, code); err == nil {
		t.Fatal("enable err must propagate")
	}
}

func TestVerifyOrBackupCode(t *testing.T) {
	ctx := context.Background()
	plain, _, err := GenerateBackupCodes(DefaultBackupCodeCount)
	if err != nil {
		t.Fatalf("GenerateBackupCodes: %v", err)
	}
	backup := newFakeBackupStore(plain)
	f := &fakeTotpStore{failures: 3}
	s := newTestService(t, f, backup)
	u := enabledUser()

	// Резервный код работает один раз и сбрасывает неудачи.
	if err := s.VerifyOrBackupCode(ctx, u, testSecret, plain[0]); err != nil {
		t.Fatalf("backup code: %v", err)
	}
	if f.failures != 0 {
		t.Fatalf("backup success must clear failures, got %d", f.failures)
	}
	// Второй раз — отказ и одна неудача.
	if err := s.VerifyOrBackupCode(ctx, u, testSecret, plain[0]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("backup reuse: %v", err)
	}
	if f.failures != 1 {
		t.Fatalf("failed backup must register exactly one failure, got %d", f.failures)
	}
	// Неверный TOTP без backup-формы — тоже одна неудача (не две).
	if err := s.VerifyOrBackupCode(ctx, u, testSecret, "000000"); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong totp: %v", err)
	}
	if f.failures != 2 {
		t.Fatalf("wrong totp must register one failure, got %d", f.failures)
	}
	// Валидный TOTP по-прежнему работает.
	if err := s.VerifyOrBackupCode(ctx, u, testSecret, codeNow(t, testSecret, testNow)); err != nil {
		t.Fatalf("totp via combined: %v", err)
	}
}

func TestVerifyOrBackupParallelSingleUse(t *testing.T) {
	ctx := context.Background()
	plain, _, err := GenerateBackupCodes(1)
	if err != nil {
		t.Fatalf("GenerateBackupCodes: %v", err)
	}
	backup := newFakeBackupStore(plain)
	f := &fakeTotpStore{}
	s := newTestService(t, f, backup)
	u := enabledUser()
	const n = 16
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- s.VerifyOrBackupCode(ctx, u, testSecret, plain[0])
		}()
	}
	wg.Wait()
	close(results)
	okCount := 0
	for err := range results {
		if err == nil {
			okCount++
		}
	}
	if okCount != 1 {
		t.Fatalf("parallel backup consume: %d successes, want exactly 1", okCount)
	}
}

func TestVerifyOrBackupGuards(t *testing.T) {
	ctx := context.Background()
	f := &fakeTotpStore{}
	s := newTestService(t, f, nil) // backup == nil
	u := enabledUser()
	if err := s.VerifyOrBackupCode(ctx, u, "", "123456"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("no secret no backup: %v", err)
	}
	pending := u
	pending.TotpEnabled = false
	if err := s.VerifyOrBackupCode(ctx, pending, testSecret, "123456"); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("pending combined: %v", err)
	}
	// Ошибка backup-store (не ErrNotFound) пробрасывается.
	s2 := newTestService(t, f, &errBackupStore{})
	plain, _, _ := GenerateBackupCodes(1)
	if err := s2.VerifyOrBackupCode(ctx, u, testSecret, plain[0]); err == nil || errors.Is(err, ErrInvalidCode) {
		t.Fatalf("backup store err must wrap, got %v", err)
	}
	// Clear failures ошибка после backup успеха пробрасывается.
	f3 := &fakeTotpStore{clearErr: errors.New("db down")}
	backup3 := newFakeBackupStore(plain)
	s3 := newTestService(t, f3, backup3)
	if err := s3.VerifyOrBackupCode(ctx, u, testSecret, plain[0]); err == nil {
		t.Fatal("clear after backup must propagate err")
	}
}

type errBackupStore struct{}

func (errBackupStore) ConsumeBackupCode(context.Context, int64, []byte) error {
	return errors.New("db down")
}

func TestBackupCodesGeneration(t *testing.T) {
	if _, _, err := GenerateBackupCodes(0); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("count 0: %v", err)
	}
	if _, _, err := GenerateBackupCodes(33); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("count 33: %v", err)
	}
	plain, hashes, err := GenerateBackupCodes(DefaultBackupCodeCount)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("got %d codes", len(plain))
	}
	seen := map[string]bool{}
	for i, c := range plain {
		if seen[c] {
			t.Fatal("duplicate backup codes")
		}
		seen[c] = true
		if !IsBackupCodeShape(c) {
			t.Fatalf("code %q bad shape", c)
		}
		if len(hashes[i]) != 32 {
			t.Fatalf("hash len = %d", len(hashes[i]))
		}
		// Хэш равен store.HashToken(нормализованный код).
		if string(hashes[i]) != string(store.HashToken(NormalizeBackupCode(c))) {
			t.Fatal("hash must equal store.HashToken(normalized)")
		}
		if string(hashes[i]) == c {
			t.Fatal("hash must not be plaintext")
		}
	}
}

func TestBackupCodeNormalizeAndShape(t *testing.T) {
	code := "abcde-fghjk" // не из алфавита целиком — только нормализация
	if NormalizeBackupCode(" abcde-FGHJK ") != "ABCDEFGHJK" {
		t.Fatalf("normalize = %q", NormalizeBackupCode(" abcde-FGHJK "))
	}
	_ = code
	if !IsBackupCodeShape("ABCDE-FGHJK") {
		t.Fatal("valid shape must pass") // F,G,H,J,K все в алфавите
	}
	for _, bad := range []string{"123456", "ABCDE", "ABCDE-FGHIJ", "abcde-0fghj", ""} {
		if IsBackupCodeShape(bad) {
			t.Fatalf("%q must not be backup shape", bad)
		}
	}
	// Hash инвариантен к регистру/дефисам.
	if string(BackupCodeHash("ABCDE-FGHJK")) != string(BackupCodeHash("abcdefghjk")) {
		t.Fatal("hash must be normalization-invariant")
	}
}

func TestAtVariantsAndPolicyGetter(t *testing.T) {
	ctx := context.Background()
	f := &fakeTotpStore{}
	s := newTestService(t, f, nil)
	if s.Policy() != DefaultPolicy() {
		t.Fatalf("policy = %+v", s.Policy())
	}
	u := enabledUser()
	code := codeNow(t, testSecret, testNow)
	if err := s.VerifyCodeAt(ctx, u, testSecret, code, testNow); err != nil {
		t.Fatalf("VerifyCodeAt: %v", err)
	}
	pending := store.User{ID: 11}
	// В момент testNow шаг уже продвинут store выше; confirm свежим фейкомAt.
	f2 := &fakeTotpStore{}
	s2 := newTestService(t, f2, nil)
	if err := s2.ConfirmEnrollmentAt(ctx, pending, testSecret, code, testNow); err != nil {
		t.Fatalf("ConfirmEnrollmentAt: %v", err)
	}
	f3 := &fakeTotpStore{}
	s3 := newTestService(t, f3, nil)
	if err := s3.VerifyOrBackupCodeAt(ctx, u, testSecret, code, testNow); err != nil {
		t.Fatalf("VerifyOrBackupCodeAt: %v", err)
	}
}

func TestMatchEpochAndConstantTime(t *testing.T) {
	epoch := time.Unix(0, 0).UTC()
	c, err := CodeAt(testSecret, 0)
	if err != nil {
		t.Fatalf("CodeAt 0: %v", err)
	}
	if step, ok := Match(testSecret, c, epoch); !ok || step != 0 {
		t.Fatalf("epoch match = %d,%v", step, ok)
	}
	if !constantTimeEqual("123456", "123456") || constantTimeEqual("123456", "123457") || constantTimeEqual("1", "12") {
		t.Fatal("constantTimeEqual semantics broken")
	}
}

func TestConfirmStoreErrorBranches(t *testing.T) {
	ctx := context.Background()
	pending := store.User{ID: 13}
	code := codeNow(t, testSecret, testNow)
	// UpdateTimestep replay от store внутри confirm.
	f1 := &fakeTotpStore{updateStepErr: store.ErrTOTPReplay}
	s1 := newTestService(t, f1, nil)
	if err := s1.ConfirmEnrollment(ctx, pending, testSecret, code); !errors.Is(err, ErrReplay) {
		t.Fatalf("confirm replay wrap: %v", err)
	}
	// UpdateTimestep общая ошибка.
	f2 := &fakeTotpStore{updateStepErr: errors.New("db down")}
	s2 := newTestService(t, f2, nil)
	if err := s2.ConfirmEnrollment(ctx, pending, testSecret, code); err == nil || errors.Is(err, ErrReplay) {
		t.Fatalf("confirm update err: %v", err)
	}
	// ClearFailures ошибка после enable.
	f3 := &fakeTotpStore{clearErr: errors.New("db down")}
	s3 := newTestService(t, f3, nil)
	if err := s3.ConfirmEnrollment(ctx, pending, testSecret, code); err == nil {
		t.Fatal("confirm clear err must propagate")
	}
}

func TestVerifyOrBackupReplayBranch(t *testing.T) {
	ctx := context.Background()
	f := &fakeTotpStore{}
	s := newTestService(t, f, nil)
	u := enabledUser()
	u.TotpLastTimestep = Timestep(testNow)
	if err := s.VerifyOrBackupCode(ctx, u, testSecret, codeNow(t, testSecret, testNow)); !errors.Is(err, ErrReplay) {
		t.Fatalf("combined replay: %v", err)
	}
}
