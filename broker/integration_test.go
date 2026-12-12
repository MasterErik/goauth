// Интеграционные тесты broker на реальном PostgreSQL (store/postgres):
// полный парольный жизненный цикл (register/confirm/login/refresh rotation/
// change/reset), TOTP-логин с anti-replay и резервными кодами, строгая
// линковка (google-линковка, facebook-отказ, facebook-новый аккаунт).
// Запуск: GOAUTH_TEST_DATABASE_URL=... go test -tags integration -p 1 ./broker/...
//go:build integration

package broker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/store"
	"github.com/mastererik/goauth/store/postgres"
)

var testDB *postgres.DB

const pgSchemaPath = "../db/schema.sql"

func TestMain(m *testing.M) {
	dsn := os.Getenv("GOAUTH_TEST_BROKER_DATABASE_URL")
	if dsn == "" {
		base := os.Getenv("GOAUTH_TEST_DATABASE_URL")
		if base == "" {
			fmt.Fprintln(os.Stderr, "GOAUTH_TEST_DATABASE_URL обязателен для -tags integration")
			os.Exit(1)
		}
		dsn = strings.Replace(base, "/goauth_test", "/goauth_test_broker", 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := postgres.Open(ctx, dsn, postgres.PoolConfig{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "open: %v\n", err)
		os.Exit(1)
	}
	testDB = db
	if err := setupBrokerSchema(dsn); err != nil {
		fmt.Fprintf(os.Stderr, "schema: %v\n", err)
		_ = db.Close()
		os.Exit(1)
	}
	code := m.Run()
	if err := db.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "close: %v\n", err)
	}
	os.Exit(code)
}

// setupBrokerSchema пересоздаёт схему auth из db/schema.sql.
func setupBrokerSchema(dsn string) error {
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		return fmt.Errorf("setup pool: %w", err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, `DROP SCHEMA IF EXISTS auth CASCADE`); err != nil {
		return fmt.Errorf("drop schema: %w", err)
	}
	sqlBytes, err := os.ReadFile(pgSchemaPath)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	if _, err := pool.Exec(ctx, string(sqlBytes)); err != nil {
		return fmt.Errorf("exec schema: %w", err)
	}
	return nil
}

// pgEnv — окружение broker над реальным PostgreSQL.
type pgEnv struct {
	db   *postgres.DB
	svc  *AuthService
	mail *fakeMailer
}

func newPgEnv(t *testing.T, grace time.Duration) *pgEnv {
	t.Helper()
	if testDB == nil {
		t.Fatal("integration DB is not initialized (TestMain)")
	}
	cfg := DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.Mailer = &fakeMailer{}
	cfg.Users = testDB
	cfg.Sessions = testDB
	cfg.Refresh = testDB
	cfg.EmailTokens = testDB
	cfg.Totp = testDB
	cfg.BackupCodes = testDB
	cfg.Federated = testDB
	cfg.Hasher = fastHasher(t, 1024)
	cfg.Keyring = testKeyring(t)
	if grace > 0 {
		cfg.RefreshGrace = grace
	}
	svc, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}
	mail := cfg.Mailer.(*fakeMailer)
	return &pgEnv{db: testDB, svc: svc, mail: mail}
}

// newPgOAuthEnv — как newPgEnv, но с OAuth-провайдерами поверх fakeProvider.
func newPgOAuthEnv(t *testing.T, prov, plain *fakeProvider, clock *testClock) *pgEnv {
	t.Helper()
	e := newPgEnv(t, 0)
	cfg := DefaultConfig()
	cfg.BaseURL = "https://auth.example.com"
	cfg.Mailer = e.mail
	cfg.Users, cfg.Sessions, cfg.Refresh, cfg.EmailTokens, cfg.Totp = e.db, e.db, e.db, e.db, e.db
	cfg.BackupCodes, cfg.Federated = e.db, e.db
	cfg.Hasher = fastHasher(t, 1024)
	cfg.Keyring = testKeyring(t)
	cfg.Now = clock.Now
	cfg.Providers = map[string]OAuthProvider{
		"google": {
			ClientID: "oauth-client-1", ClientSecret: "oauth-secret",
			RedirectURL: "https://auth.example.com/oauth2/google/callback",
			AuthURL:     prov.srv.URL + "/authorize", TokenURL: prov.srv.URL + "/token",
			Issuer: prov.srv.URL, UserInfoURL: prov.srv.URL + "/userinfo",
			JWKSURL: prov.srv.URL + "/jwks",
			Scopes:  []string{"openid", "email"}, OIDC: true, TrustEmailForLinking: true,
		},
		"facebook": {
			ClientID: "fb-client", ClientSecret: "fb-secret",
			RedirectURL: "https://auth.example.com/oauth2/facebook/callback",
			AuthURL:     plain.srv.URL + "/authorize", TokenURL: plain.srv.URL + "/token",
			UserInfoURL: plain.srv.URL + "/userinfo",
			Scopes:      []string{"email"}, OIDC: false, TrustEmailForLinking: true,
		},
	}
	svc, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("broker oauth: %v", err)
	}
	e.svc = svc
	return e
}

func pgUniqueEmail(prefix string) string {
	return fmt.Sprintf("%s-%d@example.com", prefix, time.Now().UnixNano())
}

// pgRegisterConfirmed: register -> confirm по токену из письма fakeMailer.
func (e *pgEnv) registerConfirmed(t *testing.T, email, password string) {
	t.Helper()
	ctx := context.Background()
	if err := e.svc.Register(ctx, email, password); err != nil {
		t.Fatalf("register: %v", err)
	}
	confirmURLs := e.mail.find("confirm")
	if len(confirmURLs) == 0 {
		t.Fatal("no confirmation email sent")
	}
	last := confirmURLs[len(confirmURLs)-1]
	if last.to != email {
		t.Fatalf("confirmation email to %q, want %q", last.to, email)
	}
	token := tokenFromActionURL(t, last.url)
	if err := e.svc.ConfirmEmail(ctx, token); err != nil {
		t.Fatalf("confirm email: %v", err)
	}
	u, err := e.db.UserByEmail(ctx, email)
	if err != nil || !u.EmailVerified {
		t.Fatalf("user after confirm: %v verified=%v", err, u.EmailVerified)
	}
}

func (e *pgEnv) latestResetToken(t *testing.T, email string) string {
	t.Helper()
	mails := e.mail.find("reset")
	if len(mails) == 0 {
		t.Fatal("no reset email sent")
	}
	last := mails[len(mails)-1]
	if last.to != email {
		t.Fatalf("reset email to %q, want %q", last.to, email)
	}
	return tokenFromActionURL(t, last.url)
}

// TestPGPasswordLifecycle: register -> confirm -> login -> refresh rotation
// (reuse после grace отклонён) -> change password -> reset password.
func TestPGPasswordLifecycle(t *testing.T) {
	const password = "pg-password-123"
	const newPassword = "pg-password-456"
	e := newPgEnv(t, time.Millisecond) // короткий grace: reuse старого refresh отклоняется
	ctx := context.Background()
	email := pgUniqueEmail("pg-life")

	e.registerConfirmed(t, email, password)

	res, err := e.svc.Login(ctx, email, password)
	if err != nil || res.Status != LoginSuccess {
		t.Fatalf("login: %v %+v", err, res)
	}

	// Ротация refresh: каждая ротация даёт новый валидный токен.
	rot1, err := e.svc.Refresh(ctx, res.RefreshToken)
	if err != nil {
		t.Fatalf("refresh 1: %v", err)
	}
	if rot1.RefreshToken == "" || rot1.RefreshToken == res.RefreshToken || rot1.UserID != res.User.UserID {
		t.Fatalf("refresh rotation 1: %+v", rot1)
	}
	rot2, err := e.svc.Refresh(ctx, rot1.RefreshToken)
	if err != nil {
		t.Fatalf("refresh 2: %v", err)
	}
	if rot2.RefreshToken == "" || rot2.RefreshToken == rot1.RefreshToken {
		t.Fatalf("refresh rotation 2: %+v", rot2)
	}
	// Повторное предъявление исходного токена после grace: отказ и отзыв
	// всей семьи (включая свежий rot2).
	time.Sleep(5 * time.Millisecond)
	if _, err := e.svc.Refresh(ctx, res.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Fatalf("old refresh reuse: err=%v, want ErrInvalidRefresh", err)
	}
	if _, err := e.svc.Refresh(ctx, rot2.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Fatalf("refresh after family revoke: err=%v, want ErrInvalidRefresh", err)
	}

	// Смена пароля: старый refresh отзывается, старый пароль не работает.
	chg, err := e.svc.ChangePassword(ctx, res.User.Sub, password, newPassword)
	if err != nil || chg.Status != LoginSuccess {
		t.Fatalf("change password: %v %+v", err, chg)
	}
	if _, err := e.svc.Refresh(ctx, rot2.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Fatalf("refresh after change password: err=%v, want ErrInvalidRefresh", err)
	}
	if _, err := e.svc.Login(ctx, email, password); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login with old password: err=%v, want ErrInvalidCredentials", err)
	}
	if _, err := e.svc.Login(ctx, email, newPassword); err != nil {
		t.Fatalf("login with new password: %v", err)
	}

	// Сброс пароля по токену из письма: новый пароль работает, прежние
	// сессии/семьи отозваны.
	if err := e.svc.RequestPasswordReset(ctx, email); err != nil {
		t.Fatalf("request reset: %v", err)
	}
	token := e.latestResetToken(t, email)
	const resetPassword = "pg-password-789"
	if err := e.svc.ResetPassword(ctx, token, resetPassword); err != nil {
		t.Fatalf("reset password: %v", err)
	}
	if _, err := e.svc.Refresh(ctx, chg.RefreshToken); !errors.Is(err, ErrInvalidRefresh) {
		t.Fatalf("refresh after reset: err=%v, want ErrInvalidRefresh", err)
	}
	if _, err := e.svc.Login(ctx, email, newPassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("login with pre-reset password: err=%v, want ErrInvalidCredentials", err)
	}
	if _, err := e.svc.Login(ctx, email, resetPassword); err != nil {
		t.Fatalf("login with reset password: %v", err)
	}
}

// TestPGTOTPAntiReplayAndBackupCode: enable -> login с TOTP (replay того же
// кода отклоняется) -> login с резервным кодом (повторное погашение — нет).
func TestPGTOTPAntiReplayAndBackupCode(t *testing.T) {
	const password = "pg-totp-password"
	e := newPgEnv(t, 0)
	ctx := context.Background()
	email := pgUniqueEmail("pg-totp")

	e.registerConfirmed(t, email, password)
	res, err := e.svc.Login(ctx, email, password)
	if err != nil || res.Status != LoginSuccess {
		t.Fatalf("login before 2fa: %v %+v", err, res)
	}

	enr, err := e.svc.BeginTOTPEnrollment(ctx, res.User.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	step := totp.Timestep(time.Now())
	code, err := totp.CodeAt(enr.Secret, step)
	if err != nil {
		t.Fatalf("totp code: %v", err)
	}
	backup, err := e.svc.ConfirmTOTPEnrollment(ctx, res.User.Sub, code)
	if err != nil || len(backup) == 0 {
		t.Fatalf("confirm enrollment: %v (%d codes)", err, len(backup))
	}

	// Логин с TOTP: прерывание -> CompleteTOTPLogin кодом следующего шага.
	res2, err := e.svc.Login(ctx, email, password)
	if err != nil || res2.Status != LoginTOTPRequired || res2.TOTPChallenge == "" {
		t.Fatalf("login with 2fa: %v %+v", err, res2)
	}
	nextCode, err := totp.CodeAt(enr.Secret, step+1)
	if err != nil {
		t.Fatalf("totp next code: %v", err)
	}
	done, err := e.svc.CompleteTOTPLogin(ctx, res2.TOTPChallenge, nextCode)
	if err != nil || done.Status != LoginSuccess {
		t.Fatalf("complete totp login: %v %+v", err, done)
	}

	// Anti-replay: тот же код второй раз не принимается (replay).
	if _, err := e.svc.VerifyTOTP(ctx, res.User.Sub, nextCode); !errors.Is(err, ErrTOTPInvalid) || !errors.Is(err, totp.ErrReplay) {
		t.Fatalf("totp replay: err=%v, want ErrTOTPInvalid/ErrReplay", err)
	}

	// Логин резервным кодом: погашение атомарное, повтор — отказ.
	res3, err := e.svc.Login(ctx, email, password)
	if err != nil || res3.Status != LoginTOTPRequired {
		t.Fatalf("login for backup: %v %+v", err, res3)
	}
	if _, err := e.svc.CompleteTOTPLogin(ctx, res3.TOTPChallenge, backup[0]); err != nil {
		t.Fatalf("backup code login: %v", err)
	}
	res4, err := e.svc.Login(ctx, email, password)
	if err != nil || res4.Status != LoginTOTPRequired {
		t.Fatalf("login for backup replay: %v %+v", err, res4)
	}
	if _, err := e.svc.CompleteTOTPLogin(ctx, res4.TOTPChallenge, backup[0]); !errors.Is(err, ErrTOTPInvalid) {
		t.Fatalf("backup code reuse: err=%v, want ErrTOTPInvalid", err)
	}
}

// TestPGFederatedLinkingMatrix: строгая линковка на реальном store —
// google-линковка верифицированного аккаунта, facebook-отказ для линковки,
// facebook-новый аккаунт для пользователя с неподтверждённым email.
func TestPGFederatedLinkingMatrix(t *testing.T) {
	const password = "pg-link-password"
	clock := &testClock{t: time.Unix(1_700_000_000, 0).UTC()}
	key := testRSAKey(t)
	prov := newFakeProvider(t, key, clock.Now) // OIDC google
	plain := newPlainProvider(t, clock.Now)    // plain facebook
	ctx := context.Background()

	// --- google: линковка к локальному verified-аккаунту.
	prov.email = pgUniqueEmail("pg-google-link")
	prov.subject = "pg-google-sub-1"
	prov.emailVerified = true
	e := newPgOAuthEnv(t, prov, plain, clock)
	e.registerConfirmed(t, prov.email, password)
	e.registerConfirmed(t, "unused-local-"+pgUniqueEmail("x"), password) // шум, не участвует

	res, _, _, err := beginAndCallback(t, &testEnv{svc: e.svc}, prov, "google")
	if err != nil || res.Status != LoginSuccess {
		t.Fatalf("google callback: %v %+v", err, res)
	}
	linked, err := e.db.UserByFederatedIdentity(ctx, "google", prov.subject)
	if err != nil || linked.ID != res.User.UserID {
		t.Fatalf("federated lookup: %v id=%d want=%d", err, linked.ID, res.User.UserID)
	}
	// Повторный callback с тем же subject — returning-user путь.
	res2, _, _, err := beginAndCallback(t, &testEnv{svc: e.svc}, prov, "google")
	if err != nil || res2.User.UserID != res.User.UserID {
		t.Fatalf("google returning: %v %+v", err, res2)
	}

	// --- facebook: линковка к тому же verified-аккаунту запрещена.
	plain.subject = "pg-fb-sub-1"
	plain.email = prov.email
	plain.emailVerified = true
	if _, _, _, err := beginAndCallback(t, &testEnv{svc: e.svc}, plain, "facebook"); !errors.Is(err, ErrOAuthLinkingDenied) {
		t.Fatalf("facebook linking: err=%v, want ErrOAuthLinkingDenied", err)
	}
	if _, err := e.db.UserByFederatedIdentity(ctx, "facebook", plain.subject); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("facebook link must not be written: %v", err)
	}

	// --- google: provider email unverified -> линковка запрещена.
	prov.subject = "pg-google-sub-2"
	prov.emailVerified = false
	if _, _, _, err := beginAndCallback(t, &testEnv{svc: e.svc}, prov, "google"); !errors.Is(err, ErrOAuthLinkingDenied) {
		t.Fatalf("google unverified linking: err=%v, want ErrOAuthLinkingDenied", err)
	}

	// --- facebook: новый аккаунт для email, которого нет локально;
	// email_verified локально остаётся false (facebook не доверяем).
	fbEmail := pgUniqueEmail("pg-fb-new")
	plain.subject = "pg-fb-sub-2"
	plain.email = fbEmail
	plain.emailVerified = true
	fbRes, _, _, err := beginAndCallback(t, &testEnv{svc: e.svc}, plain, "facebook")
	if err != nil || fbRes.Status != LoginSuccess {
		t.Fatalf("facebook new account: %v %+v", err, fbRes)
	}
	u, err := e.db.UserByEmail(ctx, fbEmail)
	if err != nil {
		t.Fatalf("facebook created user: %v", err)
	}
	if u.EmailVerified {
		t.Fatal("facebook-created user must keep email_verified=false")
	}
	if linked, err := e.db.UserByFederatedIdentity(ctx, "facebook", plain.subject); err != nil || linked.ID != u.ID {
		t.Fatalf("facebook federated lookup: %v", err)
	}
}
