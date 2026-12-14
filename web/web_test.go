// Тесты web: полный цикл register→confirm→login→profile (и с 2FA),
// сброс/смена пароля, security headers, no-store на секретных страницах,
// rate limiting, idle-таймаут сессии с touch, OAuth begin, MaxBytesReader.
// Провайдер — настоящий zitadel OP поверх fake-store'ов.
package web

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/oidc"
	"github.com/mastererik/goauth/store"
)

const (
	wEmail       = "webuser@example.com"
	wPassword    = "a strong web password 42"
	testClientID = "test-client"
)

// captureMailer перехватывает письма: токены подтверждения/сброса достаём
// из actionURL («register/reset via captured mail»).
type captureMailer struct {
	mu         sync.Mutex
	confirmURL string
	resetURL   string
}

func (m *captureMailer) SendEmailConfirmation(_ context.Context, _, actionURL string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.confirmURL = actionURL
	return nil
}

func (m *captureMailer) SendPasswordReset(_ context.Context, _, actionURL string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resetURL = actionURL
	return nil
}

func (m *captureMailer) tokenFrom(rawURL string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Query().Get("token")
}

type webEnv struct {
	fake    *fakeStore
	broker  *broker.AuthService
	server  *Server
	srv     *httptest.Server
	client  *http.Client
	hasher  *icrypto.PasswordHasher
	mailer  *captureMailer
	toucher *touchTrackingStore
}

// touchTrackingStore оборачивает fakeStore для проверки idle-логики web
// (touch и одиночный отзыв).
type touchTrackingStore struct {
	*fakeStore
	lastSeen map[string]time.Time
	revoked  map[string]bool
}

func (t *touchTrackingStore) TouchSessionLastSeen(_ context.Context, hash []byte, at time.Time) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lastSeen[string(hash)] = at
	return nil
}

func (t *touchTrackingStore) RevokeSessionByTokenHash(_ context.Context, hash []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revoked[string(hash)] = true
	delete(t.sessions, string(hash))
	return nil
}

type testBrokerKeyring struct{ kr *icrypto.Keyring }

func (a testBrokerKeyring) Encrypt(purpose string, aad broker.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a testBrokerKeyring) Decrypt(purpose string, aad broker.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

type testOIDCKeyring struct{ kr *icrypto.Keyring }

func (a testOIDCKeyring) Encrypt(purpose string, aad oidc.AAD, plaintext []byte) ([]byte, error) {
	return a.kr.Encrypt(purpose, icrypto.AAD(aad), plaintext)
}

func (a testOIDCKeyring) Decrypt(purpose string, aad oidc.AAD, envelope []byte) ([]byte, error) {
	return a.kr.Decrypt(purpose, icrypto.AAD(aad), envelope)
}

func (a testOIDCKeyring) DeriveKey(purpose, keyID string) ([]byte, error) {
	return a.kr.DeriveKey(purpose, keyID)
}

func (a testOIDCKeyring) ActiveKeyID() string {
	return a.kr.ActiveKeyID()
}

func newWebEnv(t *testing.T) *webEnv {
	t.Helper()
	return newWebEnvOpt(t, nil)
}

// newWebEnvOpt строит окружение; extra донастраивает broker-конфиг до
// создания AuthService (например, OAuth-провайдеров).
func newWebEnvOpt(t *testing.T, extra func(*broker.Config)) *webEnv {
	t.Helper()
	return newWebEnvWebOpt(t, extra, nil)
}

// newWebEnvWebOpt строит окружение; extra донастраивает broker-конфиг,
// webExtra — web.Config (например, StateCookieTTL).
func newWebEnvWebOpt(t *testing.T, extra func(*broker.Config), webExtra func(*Config)) *webEnv {
	fake := newFakeStore()
	fake.clients[testClientID] = store.Client{
		ClientID: testClientID, RedirectURIs: []string{"https://app.example/cb"},
	}

	kr, err := icrypto.NewKeyring(map[string][]byte{"k1": []byte("01234567890123456789012345678901")}, "k1")
	if err != nil {
		t.Fatalf("keyring: %v", err)
	}
	hasher, err := icrypto.NewPasswordHasher(icrypto.PasswordParams{
		Memory: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32,
	}, 2)
	if err != nil {
		t.Fatalf("hasher: %v", err)
	}

	tt := &touchTrackingStore{
		fakeStore: fake, lastSeen: map[string]time.Time{}, revoked: map[string]bool{},
	}
	mailer := &captureMailer{}

	bcfg := broker.DefaultConfig()
	bcfg.BaseURL = "https://auth.example.com"
	bcfg.Mailer = mailer
	bcfg.Users = fake
	bcfg.Sessions = tt
	bcfg.Refresh = fake
	bcfg.EmailTokens = fake
	bcfg.Totp = fake
	bcfg.BackupCodes = fake
	bcfg.Federated = tt // fakeStore: линковка федеративных идентичностей (тесты OAuth)
	bcfg.Hasher = hasher
	bcfg.Keyring = testBrokerKeyring{kr: kr}
	if extra != nil {
		extra(&bcfg)
	}
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}

	provider, storage, err := oidc.NewProvider(context.Background(), oidc.Config{
		Issuer: "https://auth.example.com", Audience: "https://api.example.com",
		Broker: svc, Users: fake, Clients: fake, Keys: fake, Ephemeral: fake,
		Sessions: tt, Refresh: fake, Runtime: fake, Keyring: testOIDCKeyring{kr: kr},
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}

	// Кнопки провайдеров на странице логина — ключи broker.Config.Providers.
	oauthIDs := []string{}
	for id := range bcfg.Providers {
		oauthIDs = append(oauthIDs, id)
	}
	baseCfg := Config{
		Broker: svc, Provider: provider, Storage: storage,
		Sessions: tt, Users: fake, SessionToucher: tt,
		BaseURL: "https://auth.example.com",
	}
	baseCfg.OAuthProviders = oauthIDs
	if webExtra != nil {
		webExtra(&baseCfg)
	}
	server, err := New(baseCfg)
	if err != nil {
		t.Fatalf("web server: %v", err)
	}
	mux := http.NewServeMux()
	server.Mount(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return &webEnv{
		fake: fake, broker: svc, server: server, srv: srv, hasher: hasher, mailer: mailer,
		toucher: tt,
		client: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Jar: newTestJar(),
		},
	}
}

// newTestJar — простейшая cookie-jar для сквозных сценариев.
type testJar struct{ cookies map[string]*http.Cookie }

func newTestJar() *testJar { return &testJar{cookies: map[string]*http.Cookie{}} }

func (j *testJar) SetCookies(u *url.URL, cs []*http.Cookie) {
	for _, c := range cs {
		j.cookies[c.Name] = c
	}
}
func (j *testJar) Cookies(u *url.URL) []*http.Cookie {
	out := []*http.Cookie{}
	for _, c := range j.cookies {
		if c.MaxAge < 0 {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (e *webEnv) postForm(t *testing.T, path string, form url.Values) *http.Response {
	t.Helper()
	resp, err := e.client.PostForm(e.srv.URL+path, form)
	if err != nil {
		t.Fatalf("post %s: %v", path, err)
	}
	return resp
}

func (e *webEnv) get(t *testing.T, path string) *http.Response {
	t.Helper()
	resp, err := e.client.Get(e.srv.URL + path)
	if err != nil {
		t.Fatalf("get %s: %v", path, err)
	}
	return resp
}

func mustStatus(t *testing.T, resp *http.Response, want int, ctx string) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("%s: status %d, want %d (loc %s)", ctx, resp.StatusCode, want, resp.Header.Get("Location"))
	}
}

func bodyOf(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}

// registerAndConfirm — регистрация + подтверждение email по токену из
// перехваченного письма.
func (e *webEnv) registerAndConfirm(t *testing.T) {
	t.Helper()
	resp := e.postForm(t, "/register", url.Values{
		"email": {wEmail}, "password": {wPassword}, "password2": {wPassword},
	})
	mustStatus(t, resp, http.StatusOK, "register")
	token := e.mailer.tokenFrom(e.mailer.confirmURL)
	if token == "" {
		t.Fatalf("no confirm token in captured mail (url %q)", e.mailer.confirmURL)
	}
	resp = e.get(t, "/confirm-email?token="+url.QueryEscape(token))
	mustStatus(t, resp, http.StatusOK, "confirm")
}

func (e *webEnv) loginDirect(t *testing.T) {
	t.Helper()
	resp := e.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "login")
}

// userByEmail возвращает пользователя fake-хранилища (для подготовки 2FA).
func (e *webEnv) userByEmail(t *testing.T) store.User {
	t.Helper()
	u, err := e.fake.UserByEmail(context.Background(), wEmail)
	if err != nil {
		t.Fatalf("user by email: %v", err)
	}
	return u
}

// --- тесты -----------------------------------------------------------------------

func TestRegisterLoginProfileLogoutCycle(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	resp := env.get(t, "/profile")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "profile")
	if !strings.Contains(body, wEmail) {
		t.Fatalf("profile does not show email")
	}

	// logout отзывает сессию; повторный /profile уводит на /login.
	resp = env.postForm(t, "/logout", url.Values{})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "logout")
	resp = env.get(t, "/profile")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "profile after logout")
	if resp.Header.Get("Location") != "/login" {
		t.Fatalf("post-logout redirect = %q", resp.Header.Get("Location"))
	}
}

func TestPasswordResetFlowViaCapturedMail(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)

	// Запрос сброса: всегда generic-ответ.
	resp := env.postForm(t, "/password-reset", url.Values{"email": {wEmail}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "reset request")
	token := env.mailer.tokenFrom(env.mailer.resetURL)
	if token == "" {
		t.Fatalf("no reset token in captured mail (url %q)", env.mailer.resetURL)
	}

	resp = env.get(t, "/password-reset/confirm?token="+url.QueryEscape(token))
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "reset confirm page")

	newPass := "a new strong password 7"
	resp = env.postForm(t, "/password-reset/confirm", url.Values{
		"token": {token}, "password": {newPass}, "password2": {newPass},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "reset submit")

	// Старый пароль больше не работает, новый — да.
	resp = env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusUnauthorized, "login with old password")
	resp = env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {newPass}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "login with new password")
}

func TestChangePasswordViaProfile(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	newPass := "changed strong password 9"
	resp := env.postForm(t, "/profile/change-password", url.Values{
		"current": {wPassword}, "new": {newPass},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "change password")

	// Старый пароль отклоняется, новый — пускает.
	resp = env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusUnauthorized, "login old")
	resp = env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {newPass}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "login new")
}

func TestLogin2FAFlowDirect(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t) // сессия для активации TOTP

	// Активация 2FA через брокера (страница setup — отдельный тест).
	user := env.userByEmail(t)
	enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code0, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	if _, err := env.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	// Логин прерывается на втором факторе: challenge в cookie.
	resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "login totp challenge")
	hasChallengeCookie := false
	for _, c := range resp.Cookies() {
		if c.Name == totpChallengeCookieName {
			hasChallengeCookie = true
		}
	}
	if !hasChallengeCookie {
		t.Fatalf("2fa challenge cookie missing")
	}

	// Код шага +1 (skew; текущий шаг израсходован активацией).
	code, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	resp = env.postForm(t, "/login/2fa", url.Values{"code": {code}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "login 2fa complete")
	if resp.Header.Get("Location") != "/profile" {
		t.Fatalf("2fa redirect = %q", resp.Header.Get("Location"))
	}
}

func TestSecurityHeadersAndCSP(t *testing.T) {
	env := newWebEnv(t)
	resp := env.get(t, "/login")
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusOK, "login page")
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("csp = %q", csp)
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("referrer policy missing")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("nosniff missing")
	}
}

func TestMaxBytesReaderRejectsHugeBody(t *testing.T) {
	env := newWebEnv(t)
	big := url.Values{"email": {strings.Repeat("a", 64<<10)}}
	resp := env.postForm(t, "/login", big)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("huge body: status %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}
}

func TestCrossOriginPOSTRejected(t *testing.T) {
	env := newWebEnv(t)
	form := strings.NewReader("email=a@b.c&password=x")
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login", form)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin post: status %d", resp.StatusCode)
	}
}

func TestLoginRateLimitPerIP(t *testing.T) {
	env := newWebEnv(t)
	for i := 0; i < 5; i++ {
		resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {"wrong " + fmt.Sprint(i)}})
		_ = resp.Body.Close()
	}
	resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {"wrong 6"}})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th login: status %d, want 429", resp.StatusCode)
	}
}

func TestSessionIdleTimeoutAndTouch(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	user := env.userByEmail(t)

	// Сессия с last_seen 13 часов назад — idle 12ч истёк.
	sess, err := env.fake.CreateSession(context.Background(), store.NewSession{
		TokenHash: store.HashToken("idle-token"), Sub: user.Sub,
		AuthTime: time.Now().Add(-23 * time.Hour), ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	idleKey := hex.EncodeToString(store.HashToken("idle-token"))
	env.fake.mu.Lock()
	s := env.fake.sessions[idleKey]
	s.LastSeenAt = time.Now().Add(-13 * time.Hour)
	env.fake.sessions[idleKey] = s
	env.fake.mu.Unlock()

	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	req.AddCookie(newSessionCookie("idle-token", sess.ExpiresAt))
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("get profile: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("idle session: status %d, want redirect to login", resp.StatusCode)
	}
	if !env.toucher.revoked[string(store.HashToken("idle-token"))] {
		t.Fatalf("idle session not revoked")
	}

	// Активная сессия с протухшим touch-порогом обновляет last_seen.
	env.fake.mu.Lock()
	env.fake.sessions[idleKey] = store.Session{
		Sub: user.Sub, AuthTime: time.Now().Add(-time.Hour),
		LastSeenAt: time.Now().Add(-5 * time.Minute), ExpiresAt: time.Now().Add(time.Hour),
	}
	env.fake.mu.Unlock()
	req2, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	req2.AddCookie(newSessionCookie("idle-token", time.Now().Add(time.Hour)))
	resp2, err := env.client.Do(req2)
	if err != nil {
		t.Fatalf("get profile 2: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("active session: status %d", resp2.StatusCode)
	}
	if _, touched := env.toucher.lastSeen[string(store.HashToken("idle-token"))]; !touched {
		t.Fatalf("session last_seen not touched")
	}
}

func TestTokenEndpointRateLimitByClient(t *testing.T) {
	env := newWebEnv(t)
	// Квота высокая (600/мин, burst 100): серия быстрых запросов упрётся.
	reqBody := "grant_type=authorization_code&code=x&client_id=" + testClientID
	hit := 0
	for i := 0; i < 120; i++ {
		req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth/token", strings.NewReader(reqBody))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("token post: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			hit++
		}
	}
	if hit == 0 {
		t.Fatalf("token per-client limiter never fired")
	}
}

func TestOAuthBeginRedirectsAndSetsStateCookie(t *testing.T) {
	env := newWebEnvOpt(t, func(cfg *broker.Config) {
		cfg.Providers = map[string]broker.OAuthProvider{
			"testprov": {
				ClientID:    "upstream-client",
				AuthURL:     "https://upstream.example/auth",
				TokenURL:    "https://upstream.example/token",
				RedirectURL: "https://auth.example.com/oauth/testprov/callback",
				Scopes:      []string{"openid", "email"},
			},
		}
	})
	resp := env.get(t, "/oauth/testprov/begin")
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusSeeOther, "oauth begin")
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "https://upstream.example/auth") {
		t.Fatalf("oauth begin location = %q", loc)
	}
	hasState := false
	for _, c := range resp.Cookies() {
		if c.Name == broker.OAuthStateCookieName && c.Value != "" {
			hasState = true
		}
	}
	if !hasState {
		t.Fatalf("state cookie not set")
	}
}

func TestTOTPSetupNoStore(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	user := env.userByEmail(t)

	sess, err := env.fake.CreateSession(context.Background(), store.NewSession{
		TokenHash: store.HashToken("totp-sess"), Sub: user.Sub,
		AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile/totp/setup", nil)
	req.AddCookie(newSessionCookie("totp-sess", sess.ExpiresAt))
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("totp setup: %v", err)
	}
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "totp setup")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("totp setup cache-control = %q", resp.Header.Get("Cache-Control"))
	}
	if !strings.Contains(body, "otpauth://") {
		t.Fatalf("totp setup fallback: no otpauth URI in page")
	}
}

func TestProfileNoStore(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	resp := env.get(t, "/profile")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "profile")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("profile cache-control = %q", resp.Header.Get("Cache-Control"))
	}
}

func TestTokenEndpointNoStore(t *testing.T) {
	env := newWebEnv(t)
	reqBody := "grant_type=authorization_code&code=x&client_id=" + testClientID
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth/token", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("token post: %v", err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token cache-control = %q", resp.Header.Get("Cache-Control"))
	}
}

func TestTokenEndpointOversizedBody413(t *testing.T) {
	env := newWebEnv(t)
	big := "grant_type=authorization_code&code=" + strings.Repeat("x", 64<<10) + "&client_id=" + testClientID
	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/oauth/token", strings.NewReader(big))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("token oversized post: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("token oversized body: status %d, want %d", resp.StatusCode, http.StatusRequestEntityTooLarge)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token oversized cache-control = %q", resp.Header.Get("Cache-Control"))
	}
}

func TestOIDCLoginFailedPreservesContextAndRetrySucceeds(t *testing.T) {
	env := newWebEnvOpt(t, func(cfg *broker.Config) {
		cfg.Providers = map[string]broker.OAuthProvider{
			"testprov": {
				ClientID:    "upstream-client",
				AuthURL:     "https://upstream.example/auth",
				TokenURL:    "https://upstream.example/token",
				RedirectURL: "https://auth.example.com/oauth/testprov/callback",
				Scopes:      []string{"openid", "email"},
			},
		}
	})
	env.registerAndConfirm(t)
	rid := pendingRequestID(t, env)

	// Неверный пароль: loginFailed должен сохранить request_id, ClientID, Scopes и OAuthProviders.
	resp := env.postForm(t, "/login", url.Values{
		"email": {wEmail}, "password": {"wrong-password"}, "request_id": {rid},
	})
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusUnauthorized, "oidc login failed")
	if !strings.Contains(body, `name="request_id" value="`+rid+`"`) {
		t.Fatalf("failed login page lost request_id %q", rid)
	}
	if !strings.Contains(body, testClientID) {
		t.Fatalf("failed login page lost ClientID %q", testClientID)
	}
	if !strings.Contains(body, "openid") {
		t.Fatalf("failed login page lost Scopes")
	}
	if !strings.Contains(body, "/oauth/testprov/begin?request_id="+rid) {
		t.Fatalf("failed login page lost OAuthProviders with request_id")
	}

	// Повторный вход с верным паролем завершает OIDC-флоу.
	resp = env.postForm(t, "/login", url.Values{
		"email": {wEmail}, "password": {wPassword}, "request_id": {rid},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "oidc login retry")
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/authorize/callback?id="+rid) {
		t.Fatalf("oidc retry location = %q, want /authorize/callback?id=%s", loc, rid)
	}
}

func TestConfirmEmailPOSTAndBoundedToken(t *testing.T) {
	env := newWebEnv(t)
	resp := env.postForm(t, "/register", url.Values{
		"email": {wEmail}, "password": {wPassword}, "password2": {wPassword},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "register")
	token := env.mailer.tokenFrom(env.mailer.confirmURL)
	if token == "" {
		t.Fatalf("no confirm token")
	}

	// Слишком длинный GET-токен (>512) аккуратно отклоняется, не подтверждая email.
	resp = env.get(t, "/confirm-email?token="+strings.Repeat("a", 600))
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm oversized GET")
	if !strings.Contains(body, "Токен недействителен") {
		t.Fatalf("oversized GET token did not fail cleanly: %q", body)
	}

	// Слишком длинный POST-токен (>512) также отклоняется.
	resp = env.postForm(t, "/confirm-email", url.Values{"token": {strings.Repeat("b", 600)}})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm oversized POST")
	if !strings.Contains(body, "Токен недействителен") {
		t.Fatalf("oversized POST token did not fail cleanly: %q", body)
	}

	// Валидный POST /confirm-email подтверждает email.
	resp = env.postForm(t, "/confirm-email", url.Values{"token": {token}})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm POST")
	if !strings.Contains(body, "Email подтверждён") {
		t.Fatalf("POST confirm did not succeed: %q", body)
	}
	if !env.userByEmail(t).EmailVerified {
		t.Fatalf("email not marked verified after POST confirm")
	}
}

func TestResetConfirmPageNoStore(t *testing.T) {
	env := newWebEnv(t)
	resp := env.get(t, "/password-reset/confirm?token=reset-tok-1")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "reset confirm page")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("reset confirm Cache-Control = %q, want no-store", cc)
	}
}

func TestLogin2FAIdentityRateLimit(t *testing.T) {
	env := newWebEnvWebOpt(t, nil, func(cfg *Config) {
		cfg.TrustedProxies = map[string]bool{"127.0.0.1": true}
	})
	env.registerAndConfirm(t)
	env.loginDirect(t)

	user := env.userByEmail(t)
	enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}
	code0, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	if _, err := env.broker.ConfirmTOTPEnrollment(context.Background(), user.Sub, code0); err != nil {
		t.Fatalf("confirm enrollment: %v", err)
	}

	resp := env.postForm(t, "/login", url.Values{"email": {wEmail}, "password": {wPassword}})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "login totp challenge")

	// Ротация IP через X-Forwarded-For: IP-лимит не срабатывает, должен сработать identity-лимит.
	for i := 1; i <= 5; i++ {
		req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login/2fa", strings.NewReader("code=000000"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i))
		r2, err := env.client.Do(req)
		if err != nil {
			t.Fatalf("2fa %d: %v", i, err)
		}
		_ = r2.Body.Close()
		if r2.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("2fa attempt %d hit 429 too early", i)
		}
	}

	req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login/2fa", strings.NewReader("code=000000"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", "198.51.100.6")
	resp, err = env.client.Do(req)
	if err != nil {
		t.Fatalf("2fa 6: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th 2fa attempt: status %d, want 429", resp.StatusCode)
	}
}

func TestAdditionalEndpointsRateLimited(t *testing.T) {
	cases := []struct {
		name   string
		method string
		path   string
		body   string
		authed bool
	}{
		{"confirm-email GET", http.MethodGet, "/confirm-email?token=bad", "", false},
		{"confirm-email POST", http.MethodPost, "/confirm-email", "token=bad", false},
		{"oauth begin", http.MethodGet, "/oauth/testprov/begin", "", false},
		{"oauth callback", http.MethodGet, "/oauth/testprov/callback?code=c&state=s", "", false},
		{"totp setup", http.MethodGet, "/profile/totp/setup", "", true},
		{"totp confirm", http.MethodPost, "/profile/totp/confirm", "code=000000", true},
		{"change password", http.MethodPost, "/profile/change-password", "current=a&new=b", true},
		{"logout", http.MethodPost, "/logout", "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newWebEnv(t)
			var sessCookie *http.Cookie
			if tc.authed {
				env.registerAndConfirm(t)
				user := env.userByEmail(t)
				sess, err := env.fake.CreateSession(context.Background(), store.NewSession{
					TokenHash: store.HashToken("rl-sess"), Sub: user.Sub,
					AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
				})
				if err != nil {
					t.Fatalf("session: %v", err)
				}
				sessCookie = newSessionCookie("rl-sess", sess.ExpiresAt)
			}

			doReq := func() *http.Response {
				var bodyReader io.Reader
				if tc.method == http.MethodPost {
					bodyReader = strings.NewReader(tc.body)
				}
				req, _ := http.NewRequest(tc.method, env.srv.URL+tc.path, bodyReader)
				if tc.method == http.MethodPost {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if sessCookie != nil {
					req.AddCookie(sessCookie)
				}
				resp, err := env.client.Do(req)
				if err != nil {
					t.Fatalf("%s %s: %v", tc.method, tc.path, err)
				}
				return resp
			}

			for i := 0; i < 5; i++ {
				resp := doReq()
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusTooManyRequests {
					t.Fatalf("attempt %d hit 429 too early", i+1)
				}
			}
			resp := doReq()
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("6th attempt: status %d, want 429", resp.StatusCode)
			}
		})
	}
}

func TestCrossOriginProtection(t *testing.T) {
	cases := []struct {
		name       string
		origin     string
		wantReject bool
	}{
		{"absent origin", "", false},
		{"matching BaseURL", "https://auth.example.com", false},
		{"matching BaseURL uppercase", "https://AUTH.EXAMPLE.COM", false},
		{"matching BaseURL trailing slash", "https://auth.example.com/", false},
		{"scheme mismatch http vs https", "http://auth.example.com", true},
		{"port mismatch", "https://auth.example.com:8443", true},
		{"host mismatch", "https://evil.example", true},
		{"null origin", "null", true},
		{"origin with path", "https://auth.example.com/login", true},
		{"origin with userinfo", "https://user@auth.example.com", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newWebEnv(t)
			req, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/login", strings.NewReader("email=a@b.c&password=x"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			resp, err := env.client.Do(req)
			if err != nil {
				t.Fatalf("post: %v", err)
			}
			_ = resp.Body.Close()
			if tc.wantReject && resp.StatusCode != http.StatusForbidden {
				t.Fatalf("origin %q: status %d, want 403", tc.origin, resp.StatusCode)
			}
			if !tc.wantReject && resp.StatusCode == http.StatusForbidden {
				t.Fatalf("origin %q: got 403, want allowed", tc.origin)
			}
		})
	}
}

func TestPublicPagesAndAssets(t *testing.T) {
	env := newWebEnv(t)

	resp := env.get(t, "/register")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "registerPage")
	if !strings.Contains(body, "Регистрация") {
		t.Fatalf("registerPage missing title")
	}

	resp = env.get(t, "/password-reset")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "resetRequestPage")
	if !strings.Contains(body, "Восстановление пароля") {
		t.Fatalf("resetRequestPage missing title")
	}

	resp = env.get(t, "/healthz")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "health")
	if body != "ok" {
		t.Fatalf("health body = %q, want ok", body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("health Content-Type = %q", ct)
	}

	resp = env.get(t, "/assets/style.css")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "assetStylesheet")
	if body == "" {
		t.Fatalf("assetStylesheet empty")
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Fatalf("style.css Content-Type = %q", ct)
	}

	// notFound handler directly (also covers non-root path in homeRedirect).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/missing-page", nil)
	env.server.homeRedirect(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("notFound status = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Страница не найдена") {
		t.Fatalf("notFound body = %q", rec.Body.String())
	}
}

func TestHomeRedirect(t *testing.T) {
	env := newWebEnv(t)

	// Unauthenticated -> /login
	resp := env.get(t, "/")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "home unauthenticated")
	if loc := resp.Header.Get("Location"); loc != "/login" {
		t.Fatalf("home unauthenticated Location = %q, want /login", loc)
	}

	// Authenticated -> /profile
	env.registerAndConfirm(t)
	env.loginDirect(t)
	resp = env.get(t, "/")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusSeeOther, "home authenticated")
	if loc := resp.Header.Get("Location"); loc != "/profile" {
		t.Fatalf("home authenticated Location = %q, want /profile", loc)
	}
}

func TestTOTPConfirmSubmit(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	user := env.userByEmail(t)
	enr, err := env.broker.BeginTOTPEnrollment(context.Background(), user.Sub)
	if err != nil {
		t.Fatalf("begin enrollment: %v", err)
	}

	// Invalid code -> 400
	resp := env.postForm(t, "/profile/totp/confirm", url.Values{"code": {"000000"}})
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusBadRequest, "totp confirm invalid")
	if !strings.Contains(body, "Код неверен") {
		t.Fatalf("totp confirm invalid body = %q", body)
	}
	if env.userByEmail(t).TotpEnabled {
		t.Fatalf("TotpEnabled should remain false after invalid code")
	}

	// Valid code -> 200, no-store, backup codes, TotpEnabled=true
	code, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now()))
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	resp = env.postForm(t, "/profile/totp/confirm", url.Values{"code": {code}})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "totp confirm valid")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("totp confirm Cache-Control = %q, want no-store", cc)
	}
	if !strings.Contains(body, "2FA включена") {
		t.Fatalf("totp confirm missing success title")
	}
	if !env.userByEmail(t).TotpEnabled {
		t.Fatalf("TotpEnabled should be true after valid confirm")
	}
}

func TestOldSessionCookieInvalidatedAfterRotation(t *testing.T) {
	env := newWebEnv(t)
	env.registerAndConfirm(t)
	env.loginDirect(t)

	u, _ := url.Parse(env.srv.URL)
	var oldCookie *http.Cookie
	for _, c := range env.client.Jar.Cookies(u) {
		if c.Name == SessionCookieName {
			oldCookie = &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	if oldCookie == nil {
		t.Fatalf("session cookie not found after login")
	}

	newPass := "rotated password 12345"
	resp := env.postForm(t, "/profile/change-password", url.Values{
		"current": {wPassword}, "new": {newPass},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "change password")

	// New cookie works.
	resp = env.get(t, "/profile")
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "profile with new cookie")

	// Old cookie is rejected.
	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	req.AddCookie(oldCookie)
	noJarClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := noJarClient.Do(req)
	if err != nil {
		t.Fatalf("get profile with old cookie: %v", err)
	}
	_ = resp.Body.Close()
	mustStatus(t, resp, http.StatusSeeOther, "profile with old cookie")
	if loc := resp.Header.Get("Location"); loc != "/login" {
		t.Fatalf("old cookie redirect = %q, want /login", loc)
	}
}

type expiredEmailTokenStore struct {
	*fakeStore
}

func (s *expiredEmailTokenStore) Consume(_ context.Context, _ store.EmailTokenKind, _ string) (int64, error) {
	return 0, store.ErrTokenExpired
}

func TestConfirmEmailTokenEdgeCases(t *testing.T) {
	env := newWebEnv(t)

	// Missing token
	resp := env.get(t, "/confirm-email")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm missing")
	if !strings.Contains(body, "Токен подтверждения отсутствует") {
		t.Fatalf("confirm missing body = %q", body)
	}

	// Wrong token
	resp = env.get(t, "/confirm-email?token=nonexistent-token")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm wrong")
	if !strings.Contains(body, "Токен недействителен или истёк") {
		t.Fatalf("confirm wrong body = %q", body)
	}

	// Expired token
	envExp := newWebEnvOpt(t, func(cfg *broker.Config) {
		cfg.EmailTokens = &expiredEmailTokenStore{fakeStore: cfg.EmailTokens.(*fakeStore)}
	})
	resp = envExp.get(t, "/confirm-email?token=expired-token-123")
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "confirm expired")
	if !strings.Contains(body, "Токен недействителен или истёк") {
		t.Fatalf("confirm expired body = %q", body)
	}
}

func TestResetConfirmEdgeCases(t *testing.T) {
	env := newWebEnv(t)

	// GET without token -> 400 + no-store
	resp := env.get(t, "/password-reset/confirm")
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusBadRequest, "reset confirm missing token")
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("reset confirm 400 Cache-Control = %q, want no-store", cc)
	}
	if !strings.Contains(body, "Ссылка недействительна") {
		t.Fatalf("reset confirm missing token body = %q", body)
	}

	// POST with mismatched passwords -> 400
	resp = env.postForm(t, "/password-reset/confirm", url.Values{
		"token": {"tok-1"}, "password": {"password-one-1"}, "password2": {"password-two-2"},
	})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusBadRequest, "reset confirm mismatch")
	if !strings.Contains(body, "Пароли не совпадают") {
		t.Fatalf("reset confirm mismatch body = %q", body)
	}

	// POST with invalid/unknown token -> 400
	resp = env.postForm(t, "/password-reset/confirm", url.Values{
		"token": {"wrong-reset-token"}, "password": {"a valid new password 1"}, "password2": {"a valid new password 1"},
	})
	body = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusBadRequest, "reset confirm bad token")
	if !strings.Contains(body, "Ссылка недействительна или истекла") {
		t.Fatalf("reset confirm bad token body = %q", body)
	}
}

func TestSessionAbsoluteExpiry(t *testing.T) {
	now := time.Now()
	env := newWebEnvWebOpt(t, nil, func(cfg *Config) {
		cfg.Now = func() time.Time { return now.Add(2 * time.Hour) }
	})
	env.registerAndConfirm(t)
	user := env.userByEmail(t)

	// Session not expired by wall clock in fakeStore, but expired relative to s.cfg.now() (now.Before(sess.ExpiresAt) == false).
	_, err := env.fake.CreateSession(context.Background(), store.NewSession{
		TokenHash: store.HashToken("abs-expired-token"), Sub: user.Sub,
		AuthTime: now, ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	absKey := hex.EncodeToString(store.HashToken("abs-expired-token"))
	env.fake.mu.Lock()
	s := env.fake.sessions[absKey]
	s.LastSeenAt = now.Add(2 * time.Hour) // recent relative to s.cfg.now(), so idle does not trigger first
	env.fake.sessions[absKey] = s
	env.fake.mu.Unlock()

	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/profile", nil)
	req.AddCookie(newSessionCookie("abs-expired-token", now.Add(time.Hour)))
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("get profile: %v", err)
	}
	_ = resp.Body.Close()
	mustStatus(t, resp, http.StatusSeeOther, "absolute expired session")
	if loc := resp.Header.Get("Location"); loc != "/login" {
		t.Fatalf("absolute expired redirect = %q, want /login", loc)
	}
	if !env.toucher.revoked[string(store.HashToken("abs-expired-token"))] {
		t.Fatalf("absolute expired session not revoked")
	}
}
