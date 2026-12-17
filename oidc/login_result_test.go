// Тесты CompleteLoginWithResult: завершение pending-запроса уже
// финализированным брокером результатом (федеративный путь), негативы
// (ErrRequestDone/ErrRequestNotFound) и переживание «рестарта».
package oidc

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/store"
)

// finalizeLikeOAuthCallback — результат, который HandleOAuthCallback
// отдал бы web: сессия и refresh-семья уже созданы брокером.
func finalizeLikeOAuthCallback(t *testing.T, e *testEnv) broker.LoginResult {
	t.Helper()
	res, err := e.brokerSvc.FinalizeLogin(context.Background(), broker.AuthenticatedUser{
		UserID: e.user.ID, Sub: e.user.Sub, EmailNormalized: testEmail, EmailVerified: true,
	})
	if err != nil {
		t.Fatalf("finalize login: %v", err)
	}
	return res
}

func TestCompleteLoginWithResultDoneAndNegatives(t *testing.T) {
	env := setupEnv(t, 0)
	rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if resp.StatusCode != http.StatusFound || rid == "" {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	res := finalizeLikeOAuthCallback(t, env)

	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, res, nil); err != nil {
		t.Fatalf("complete with result: %v", err)
	}
	// Повторный вызов — ErrRequestDone.
	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, res, nil); !errors.Is(err, ErrRequestDone) {
		t.Fatalf("repeat complete: err %v, want ErrRequestDone", err)
	}
	// Неизвестный requestID — ErrRequestNotFound.
	if err := env.storage.CompleteLoginWithResult(context.Background(), "no-such-rid", res, nil); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("unknown rid: err %v, want ErrRequestNotFound", err)
	}
	// Запрос действительно Done: код выдаётся и обменивается.
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("exchange: status %d: %+v", status, tr)
	}
}

// TestCompleteLoginWithResultGuards — res.Status != LoginSuccess →
// ErrInvalidLoginResult; непустой res.OIDCRequestID != requestID →
// ErrRequestMismatch; guards НЕ помечают запрос done (валидный res после
// отказа всё ещё завершает его).
func TestCompleteLoginWithResultGuards(t *testing.T) {
	env := setupEnv(t, 0)
	rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if resp.StatusCode != http.StatusFound || rid == "" {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	res := finalizeLikeOAuthCallback(t, env)

	// Не-успешный результат (TOTP-прерывание) — ErrInvalidLoginResult.
	totpRes := res
	totpRes.Status = broker.LoginTOTPRequired
	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, totpRes, nil); !errors.Is(err, ErrInvalidLoginResult) {
		t.Fatalf("totp status guard: err %v, want ErrInvalidLoginResult", err)
	}
	// Результат «чужого» запроса — ErrRequestMismatch.
	mismatch := res
	mismatch.OIDCRequestID = "req-other-42"
	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, mismatch, nil); !errors.Is(err, ErrRequestMismatch) {
		t.Fatalf("request mismatch guard: err %v, want ErrRequestMismatch", err)
	}
	// Guards не сожгли запрос: совпавший OIDCRequestID завершает успешно.
	matched := res
	matched.OIDCRequestID = rid
	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, matched, nil); err != nil {
		t.Fatalf("complete with matching result: %v", err)
	}
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("exchange after guards: status %d: %+v", status, tr)
	}
}

func TestCompleteLoginWithResultSurvivesRestart(t *testing.T) {
	env := setupEnv(t, 0)
	rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if resp.StatusCode != http.StatusFound || rid == "" {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	res := finalizeLikeOAuthCallback(t, env)
	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, res, nil); err != nil {
		t.Fatalf("complete with result: %v", err)
	}
	code := env.callbackCode(t, rid)

	env2 := env.restart(t)
	// Снимок (done=true) восстановлен из БД: повторное завершение — ErrRequestDone.
	if err := env2.storage.CompleteLoginWithResult(context.Background(), rid, res, nil); !errors.Is(err, ErrRequestDone) {
		t.Fatalf("complete after restart: err %v, want ErrRequestDone", err)
	}
	// Код, выданный до «рестарта», обменивается (реконструкция из oauth_codes).
	status, tr := env2.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("exchange after restart: status %d: %+v", status, tr)
	}
}

// TestCompleteLoginWithResultAMR — федеративные ветки: без 2FA amr
// опускается (nil), с 2FA — ["otp"]; persist ровно один раз; повтор —
// ErrRequestDone.
func TestCompleteLoginWithResultAMR(t *testing.T) {
	tests := []struct {
		name   string
		amr    []string
		expect []string // nil = claim отсутствует
	}{
		{"no-2fa-amr-omitted", nil, nil},
		{"with-2fa-amr-otp", []string{"otp"}, []string{"otp"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := setupEnv(t, 0)
			rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
			if resp.StatusCode != http.StatusFound || rid == "" {
				t.Fatalf("authorize status %d", resp.StatusCode)
			}
			res := finalizeLikeOAuthCallback(t, env)
			if err := env.storage.CompleteLoginWithResult(context.Background(), rid, res, tc.amr); err != nil {
				t.Fatalf("complete with result: %v", err)
			}
			// 1 persist при создании + 1 на finish-путь.
			if got := env.fake.authRequestPersists(); got != 2 {
				t.Fatalf("auth request persists=%d, want 2", got)
			}
			if err := env.storage.CompleteLoginWithResult(context.Background(), rid, res, tc.amr); !errors.Is(err, ErrRequestDone) {
				t.Fatalf("repeat complete: err %v, want ErrRequestDone", err)
			}
			code := env.callbackCode(t, rid)
			status, tr := env.exchangeCode(t, code, testVerifier)
			if status != http.StatusOK {
				t.Fatalf("exchange: %d %+v", status, tr)
			}
			idt := parseJWT(t, tr.IDToken)
			verifyJWTSignature(t, idt, env.jwks(t))
			amr := claimList(idt.Claims, "amr")
			if tc.expect == nil {
				if len(amr) != 0 {
					t.Errorf("id_token amr=%v, want absent", amr)
				}
				return
			}
			if len(amr) != len(tc.expect) || amr[0] != tc.expect[0] {
				t.Errorf("id_token amr=%v, want %v", amr, tc.expect)
			}
		})
	}
}

// TestTOTPLoginAMRExact — native pwd+TOTP: amr ровно ["pwd","otp"],
// persist 3 раза (создание + промежуточный PasswordUserSub при TOTPRequired + TOTPLogin finish).
func TestTOTPLoginAMRExact(t *testing.T) {
	env := setupEnv(t, 0)
	ctx := context.Background()
	enr, err := env.brokerSvc.BeginTOTPEnrollment(ctx, env.user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code1, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.brokerSvc.ConfirmTOTPEnrollment(ctx, env.user.Sub, code1); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}
	rid, _ := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if rid == "" {
		t.Fatal("authorize failed")
	}
	if _, err := env.storage.PasswordLogin(ctx, rid, testEmail, testPassword); err != nil {
		t.Fatalf("password login: %v", err)
	}
	code2, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.storage.TOTPLogin(ctx, rid, code2); err != nil {
		t.Fatalf("totp login: %v", err)
	}
	// 1 persist при создании + 1 на PasswordLogin(TOTPRequired) для G-8 рестарта + 1 на finish-путь (TOTPLogin).
	if got := env.fake.authRequestPersists(); got != 3 {
		t.Fatalf("auth request persists=%d, want 3", got)
	}
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK {
		t.Fatalf("exchange: %d %+v", status, tr)
	}
	idt := parseJWT(t, tr.IDToken)
	verifyJWTSignature(t, idt, env.jwks(t))
	amr := claimList(idt.Claims, "amr")
	if len(amr) != 2 || amr[0] != "pwd" || amr[1] != "otp" {
		t.Errorf("id_token amr=%v, want [pwd otp]", amr)
	}
}

// TestConcurrentPasswordLoginRace — N=8 конкурентных вызовов PasswordLogin
// на один request_id (с -race): ровно 1 успех, 1 сессия, 1 refresh-семья.
func TestConcurrentPasswordLoginRace(t *testing.T) {
	env := setupEnv(t, 0)
	rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if resp.StatusCode != http.StatusFound || rid == "" {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var okCount atomic.Int32
	var doneErrCount atomic.Int32
	errs := make(chan error, workers)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out, err := env.storage.PasswordLogin(context.Background(), rid, testEmail, testPassword)
			if err == nil && out.Done {
				okCount.Add(1)
				return
			}
			if errors.Is(err, ErrRequestDone) {
				doneErrCount.Add(1)
				return
			}
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("unexpected error: %v", err)
	}
	if okCount.Load() != 1 {
		t.Fatalf("okCount=%d, want 1", okCount.Load())
	}
	if doneErrCount.Load() != workers-1 {
		t.Fatalf("doneErrCount=%d, want %d", doneErrCount.Load(), workers-1)
	}

	env.fake.mu.Lock()
	sessCount := len(env.fake.sessions)
	families := map[string]bool{}
	for _, r := range env.fake.refresh {
		if !r.revoked {
			families[r.family] = true
		}
	}
	env.fake.mu.Unlock()

	if sessCount != 1 {
		t.Fatalf("sessions=%d, want 1", sessCount)
	}
	if len(families) != 1 {
		t.Fatalf("active refresh families=%d, want 1", len(families))
	}
}

// TestConcurrentTOTPLoginRace — N=8 конкурентных вызовов TOTPLogin на один
// request_id (с -race): ровно 1 успех, 1 сессия, 1 refresh-семья.
func TestConcurrentTOTPLoginRace(t *testing.T) {
	env := setupEnv(t, 0)
	ctx := context.Background()
	enr, err := env.brokerSvc.BeginTOTPEnrollment(ctx, env.user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code1, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.brokerSvc.ConfirmTOTPEnrollment(ctx, env.user.Sub, code1); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if resp.StatusCode != http.StatusFound || rid == "" {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	out, err := env.storage.PasswordLogin(ctx, rid, testEmail, testPassword)
	if err != nil || !out.TOTPRequired {
		t.Fatalf("password login: out=%+v err=%v", out, err)
	}

	code2, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var okCount atomic.Int32
	var doneErrCount atomic.Int32
	errs := make(chan error, workers)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := env.storage.TOTPLogin(context.Background(), rid, code2)
			if err == nil && res.Done {
				okCount.Add(1)
				return
			}
			if errors.Is(err, ErrRequestDone) {
				doneErrCount.Add(1)
				return
			}
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("unexpected error: %v", err)
	}
	if okCount.Load() != 1 {
		t.Fatalf("okCount=%d, want 1", okCount.Load())
	}
	if doneErrCount.Load() != workers-1 {
		t.Fatalf("doneErrCount=%d, want %d", doneErrCount.Load(), workers-1)
	}

	env.fake.mu.Lock()
	sessCount := len(env.fake.sessions)
	families := map[string]bool{}
	for _, r := range env.fake.refresh {
		if !r.revoked {
			families[r.family] = true
		}
	}
	env.fake.mu.Unlock()

	if sessCount != 1 {
		t.Fatalf("sessions=%d, want 1", sessCount)
	}
	if len(families) != 1 {
		t.Fatalf("active refresh families=%d, want 1", len(families))
	}
}

// testRuntimeHookStore оборачивает fakeStore для инъекции ошибки
// SaveRuntimeState и проверки RevokeSessionByTokenHash.
type testRuntimeHookStore struct {
	*fakeStore
	failAuthPersist atomic.Bool
	revokedSessions atomic.Int32
}

func (h *testRuntimeHookStore) SaveRuntimeState(ctx context.Context, s store.NewRuntimeState) error {
	if s.Kind == store.RuntimeAuthRequest && h.failAuthPersist.Load() {
		return errors.New("injected runtime persist error")
	}
	return h.fakeStore.SaveRuntimeState(ctx, s)
}

func (h *testRuntimeHookStore) RevokeSessionByTokenHash(_ context.Context, tokenHash []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.sessions, hex.EncodeToString(tokenHash))
	h.revokedSessions.Add(1)
	return nil
}

func setupHookedEnv(t *testing.T) (*testEnv, *testRuntimeHookStore) {
	t.Helper()
	base := newFakeStore()
	base.clients[testClientID] = store.Client{
		ClientID:               testClientID,
		RedirectURIs:           []string{testRedirect},
		PostLogoutRedirectURIs: []string{testPostOut},
	}
	hook := &testRuntimeHookStore{fakeStore: base}

	kr := testKeyring(t)
	hasher := testHasher(t)
	phc, err := hasher.Hash(context.Background(), testPassword)
	if err != nil {
		t.Fatalf("hash pw: %v", err)
	}
	email := testEmail
	user := hook.addUserDirect(store.User{
		EmailNormalized: &email, EmailVerified: true, PasswordHash: &phc,
	})

	bcfg := broker.DefaultConfig()
	bcfg.BaseURL = testIssuer
	bcfg.Mailer = fakeMailer{}
	bcfg.Users = hook
	bcfg.Sessions = hook
	bcfg.Refresh = hook
	bcfg.EmailTokens = hook
	bcfg.Totp = hook
	bcfg.BackupCodes = hook
	bcfg.Hasher = hasher
	bcfg.Keyring = testBrokerKeyring{kr: kr}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}

	cfg := Config{
		Issuer:       testIssuer,
		Audience:     testAudience,
		LoginURL:     "/login",
		Broker:       svc,
		Users:        hook,
		Clients:      hook,
		Keys:         hook,
		Ephemeral:    hook,
		Sessions:     hook,
		Refresh:      hook,
		Runtime:      hook,
		Keyring:      testOIDCKeyring{kr: kr},
		RefreshGrace: bcfg.RefreshGrace,
	}
	provider, storage, err := NewProvider(context.Background(), cfg)
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	srv := httptest.NewServer(provider)
	t.Cleanup(srv.Close)

	env := &testEnv{
		fake: base, storage: storage, brokerSvc: svc, keyring: kr,
		hasher: hasher, srv: srv, user: user, cfg: cfg,
		client: &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}
	env.endpoints = env.discovery(t)
	return env, hook
}

// TestPersistAuthRequestFailureRollback — при ошибке SaveRuntimeState в
// persistAuthRequest созданные сессия и refresh-семья отзываются,
// а st.done откатывается.
func TestPersistAuthRequestFailureRollback(t *testing.T) {
	t.Run("password-login", func(t *testing.T) {
		env, hook := setupHookedEnv(t)
		rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
		if resp.StatusCode != http.StatusFound || rid == "" {
			t.Fatalf("authorize status %d", resp.StatusCode)
		}

		hook.failAuthPersist.Store(true)
		if _, err := env.storage.PasswordLogin(context.Background(), rid, testEmail, testPassword); err == nil {
			t.Fatal("expected persist error, got nil")
		}

		st, err := env.storage.pendingState(context.Background(), rid)
		if err != nil {
			t.Fatalf("pendingState: %v", err)
		}
		if st.Done() {
			t.Fatal("st.Done()=true after persist failure, want false (rollback)")
		}
		if got := hook.revokedSessions.Load(); got != 1 {
			t.Fatalf("revokedSessions=%d, want 1", got)
		}
		hook.mu.Lock()
		sessCount := len(hook.sessions)
		activeRefresh := 0
		for _, r := range hook.refresh {
			if !r.revoked {
				activeRefresh++
			}
		}
		hook.mu.Unlock()
		if sessCount != 0 {
			t.Fatalf("sessions=%d, want 0 after rollback", sessCount)
		}
		if activeRefresh != 0 {
			t.Fatalf("activeRefresh=%d, want 0 after rollback", activeRefresh)
		}

		// Повторный PasswordLogin после устранения ошибки персистенции успешен.
		hook.failAuthPersist.Store(false)
		out, err := env.storage.PasswordLogin(context.Background(), rid, testEmail, testPassword)
		if err != nil || !out.Done {
			t.Fatalf("retry PasswordLogin: out=%+v err=%v", out, err)
		}
	})

	t.Run("totp-login", func(t *testing.T) {
		env, hook := setupHookedEnv(t)
		ctx := context.Background()
		enr, err := env.brokerSvc.BeginTOTPEnrollment(ctx, env.user.Sub)
		if err != nil {
			t.Fatalf("begin enrollment: %v", err)
		}
		code1, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		backupCodes, err := env.brokerSvc.ConfirmTOTPEnrollment(ctx, env.user.Sub, code1)
		if err != nil {
			t.Fatalf("confirm enrollment: %v", err)
		}
		if len(backupCodes) == 0 {
			t.Fatal("expected non-empty backup codes")
		}

		rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
		if resp.StatusCode != http.StatusFound || rid == "" {
			t.Fatalf("authorize status %d", resp.StatusCode)
		}
		out, err := env.storage.PasswordLogin(ctx, rid, testEmail, testPassword)
		if err != nil || !out.TOTPRequired {
			t.Fatalf("password login: out=%+v err=%v", out, err)
		}

		code2, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
		if err != nil {
			t.Fatal(err)
		}
		hook.failAuthPersist.Store(true)
		if _, err := env.storage.TOTPLogin(ctx, rid, code2); err == nil {
			t.Fatal("expected persist error, got nil")
		}

		st, err := env.storage.pendingState(ctx, rid)
		if err != nil {
			t.Fatalf("pendingState: %v", err)
		}
		if st.Done() {
			t.Fatal("st.Done()=true after persist failure, want false (rollback)")
		}
		st.mu.Lock()
		hasPWUser := st.passwordUser != nil
		st.mu.Unlock()
		if !hasPWUser {
			t.Fatal("st.passwordUser=nil after rollback, want restored")
		}
		if got := hook.revokedSessions.Load(); got != 1 {
			t.Fatalf("revokedSessions=%d, want 1", got)
		}
		hook.mu.Lock()
		sessCount := len(hook.sessions)
		activeRefresh := 0
		for _, r := range hook.refresh {
			if !r.revoked {
				activeRefresh++
			}
		}
		hook.mu.Unlock()
		if sessCount != 0 {
			t.Fatalf("sessions=%d, want 0 after rollback", sessCount)
		}
		if activeRefresh != 0 {
			t.Fatalf("activeRefresh=%d, want 0 after rollback", activeRefresh)
		}

		// Повтор того же TOTP-кода невозможен (anti-replay), но backup-код
		// (или код следующего шага) завершает логин после отката.
		hook.failAuthPersist.Store(false)
		if _, err := env.storage.TOTPLogin(ctx, rid, code2); err == nil {
			t.Fatal("expected replay error for reused TOTP code after rollback")
		}
		out2, err := env.storage.TOTPLogin(ctx, rid, backupCodes[0])
		if err != nil || !out2.Done {
			t.Fatalf("retry TOTPLogin with backup code: out=%+v err=%v", out2, err)
		}
	})
}
