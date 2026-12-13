// Тесты проброса pending OIDC-запроса через федеративный флоу:
// begin с request_id (валидация, 410 на неизвестный), callback завершает
// pending (редирект в OP-callback, не /profile), федеративный TOTP,
// прямой федеративный логин без request_id остаётся на /profile.
package web

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/internal/totp"
)

// fakeUpstream — настоящий HTTP upstream: /token с id_token (RS256+JWKS),
// /userinfo. Nonce тест подставляет из redirect-Location begin-запроса.
type fakeUpstream struct {
	srv *httptest.Server
	key *rsa.PrivateKey
	kid string

	mu            sync.Mutex
	subject       string
	email         string
	emailVerified bool
	nonce         string
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	p := &fakeUpstream{key: key, kid: "web-test-kid", subject: "upstream-sub-1",
		email: "fed@example.com", emailVerified: true}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", p.handleToken)
	mux.HandleFunc("/jwks", p.handleJWKS)
	mux.HandleFunc("/userinfo", p.handleUserInfo)
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *fakeUpstream) setNonceFromAuthURL(t *testing.T, authURL string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("auth url parse: %v", err)
	}
	p.mu.Lock()
	p.nonce = u.Query().Get("nonce")
	p.mu.Unlock()
}

func (p *fakeUpstream) handleToken(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "good-code" {
		http.Error(w, "bad grant", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	nonce := p.nonce
	p.mu.Unlock()
	now := time.Now()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": p.kid})
	claims, _ := json.Marshal(map[string]any{
		"iss": p.srv.URL, "aud": "upstream-client", "sub": p.subject,
		"email": p.email, "email_verified": p.emailVerified,
		"nonce": nonce, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
	})
	signing := b64url(header) + "." + b64url(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		http.Error(w, "sign failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "access-token-1", "token_type": "Bearer",
		"expires_in": 3600, "id_token": signing + "." + b64url(sig),
	})
}

func (p *fakeUpstream) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := p.key.Public().(*rsa.PublicKey)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": p.kid, "use": "sig", "alg": "RS256",
		"n": b64url(pub.N.Bytes()), "e": b64url(bigExp(pub.E)),
	}}})
}

func bigExp(e int) []byte {
	// 65537 -> [0x01, 0x00, 0x01] (big-endian, без ведущих нулей).
	var buf [8]byte
	n := 0
	for x := e; x > 0; x >>= 8 {
		buf[len(buf)-1-n] = byte(x)
		n++
	}
	return buf[len(buf)-n:]
}

func (p *fakeUpstream) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sub": p.subject, "id": p.subject, "email": p.email, "email_verified": p.emailVerified,
	})
}

// newFedEnv — web-окружение с федеративным провайдером поверх upstream.
func newFedEnv(t *testing.T, up *fakeUpstream) *webEnv {
	t.Helper()
	return newWebEnvOpt(t, func(cfg *broker.Config) {
		cfg.Providers = map[string]broker.OAuthProvider{
			"testprov": {
				ClientID: "upstream-client", ClientSecret: "upstream-secret",
				RedirectURL: "https://auth.example.com/oauth/testprov/callback",
				AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
				Issuer: up.srv.URL, UserInfoURL: up.srv.URL + "/userinfo",
				JWKSURL: up.srv.URL + "/jwks",
				Scopes:  []string{"openid", "email"}, OIDC: true, TrustEmailForLinking: true,
			},
		}
	})
}

const fedVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

// fedChallenge — S256-челлендж fedVerifier (как в oidc-тестах).
var fedChallenge = func() string {
	sum := sha256.Sum256([]byte(fedVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}()

var fedAuthorize = "/authorize?client_id=" + testClientID +
	"&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=code" +
	"&scope=openid+email+offline_access&state=st-1&nonce=n-1" +
	"&code_challenge=" + fedChallenge + "&code_challenge_method=S256"

// pendingRequestID проходит /authorize и возвращает request_id логина.
func pendingRequestID(t *testing.T, e *webEnv) string {
	t.Helper()
	resp := e.get(t, fedAuthorize)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("login location: %v", err)
	}
	rid := u.Query().Get("request_id")
	if rid == "" || !strings.HasPrefix(u.Path, "/login") {
		t.Fatalf("authorize location = %q, want /login?request_id=…", loc)
	}
	return rid
}

// beginFed начинает федеративный вход (с/без request_id) и возвращает
// redirect-Location upstream (nonce уже подставлен в fake).
func beginFed(t *testing.T, e *webEnv, rid string) string {
	t.Helper()
	path := "/oauth/testprov/begin"
	if rid != "" {
		path += "?request_id=" + url.QueryEscape(rid)
	}
	resp := e.get(t, path)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("oauth begin (rid %q): status %d, want 303", rid, resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "/authorize") {
		t.Fatalf("oauth begin location = %q", loc)
	}
	return loc
}

// callbackFed завершает upstream-флоу (code=good-code) и возвращает ответ.
func callbackFed(t *testing.T, e *webEnv, state string) *http.Response {
	t.Helper()
	return e.get(t, "/oauth/testprov/callback?code=good-code&state="+url.QueryEscape(state))
}

func stateFromAuthURL(t *testing.T, authURL string) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("auth url parse: %v", err)
	}
	return u.Query().Get("state")
}

func TestFederatedWithRequestIDCompletesPending(t *testing.T) {
	up := newFakeUpstream(t)
	env := newFedEnv(t, up)
	rid := pendingRequestID(t, env)

	// Страница логина: ссылки провайдеров несут request_id.
	resp := env.get(t, "/login?request_id="+url.QueryEscape(rid))
	body := bodyOf(t, resp)
	if !strings.Contains(body, "/oauth/testprov/begin?request_id="+rid) {
		t.Fatalf("login page lacks provider link with request_id")
	}

	// begin с request_id уводит на upstream; nonce/state из redirect.
	authURL := beginFed(t, env, rid)
	up.setNonceFromAuthURL(t, authURL)
	resp = callbackFed(t, env, stateFromAuthURL(t, authURL))
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusSeeOther, "oauth callback")
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/authorize/callback?id="+rid) {
		t.Fatalf("callback location = %q, want /authorize/callback?id=%s", loc, rid)
	}

	// Pending завершён: повторный флоу по тому же request_id — 409 на
	// callback (ErrRequestDone), без редиректа на /profile.
	authURL2 := beginFed(t, env, rid)
	up.setNonceFromAuthURL(t, authURL2)
	resp2 := callbackFed(t, env, stateFromAuthURL(t, authURL2))
	_ = bodyOf(t, resp2)
	mustStatus(t, resp2, http.StatusConflict, "begin after completion")
	if loc2 := resp2.Header.Get("Location"); loc2 != "" {
		t.Fatalf("done request redirected to %q, want message page", loc2)
	}
}

func TestFederatedBeginUnknownRequestIDGone(t *testing.T) {
	up := newFakeUpstream(t)
	env := newFedEnv(t, up)
	resp := env.get(t, "/oauth/testprov/begin?request_id=bogus")
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusGone, "begin unknown rid")
}

func TestFederatedWithoutRequestIDGoesProfile(t *testing.T) {
	up := newFakeUpstream(t)
	env := newFedEnv(t, up)
	authURL := beginFed(t, env, "")
	up.setNonceFromAuthURL(t, authURL)
	resp := callbackFed(t, env, stateFromAuthURL(t, authURL))
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusSeeOther, "oauth callback direct")
	if loc := resp.Header.Get("Location"); loc != "/profile" {
		t.Fatalf("direct federated callback location = %q, want /profile", loc)
	}
}

func TestFederatedTOTPCompletesPending(t *testing.T) {
	up := newFakeUpstream(t)
	up.mu.Lock()
	up.email = wEmail // линковка на локального пользователя с 2FA
	up.mu.Unlock()
	env := newFedEnv(t, up)
	env.registerAndConfirm(t)

	// Включаем 2FA локальному пользователю (как в TestLogin2FAFlowDirect).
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

	rid := pendingRequestID(t, env)
	authURL := beginFed(t, env, rid)
	up.setNonceFromAuthURL(t, authURL)
	resp := callbackFed(t, env, stateFromAuthURL(t, authURL))
	body := bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "federated totp challenge")
	m := regexp.MustCompile(`name="request_id" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil || m[1] != rid {
		t.Fatalf("login2fa form lacks hidden request_id %q", rid)
	}

	// Код шага +1 (текущий шаг израсходован активацией).
	code, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	resp = env.postForm(t, "/login/2fa", url.Values{"request_id": {rid}, "code": {code}})
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusSeeOther, "federated totp complete")
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/authorize/callback?id="+rid) {
		t.Fatalf("federated totp redirect = %q", loc)
	}
}

// TestFederatedTOTPRequestMismatch: challenge выдан для rid, форма с чужим
// request_id отклоняется (401) и НЕ сжигает challenge — повторная отправка
// с верным rid завершает флоу (login2FA федеративная ветка обязана звать
// CompleteTOTPLoginForRequest с request_id из формы).
func TestFederatedTOTPRequestMismatch(t *testing.T) {
	up := newFakeUpstream(t)
	up.mu.Lock()
	up.email = wEmail
	up.mu.Unlock()
	env := newFedEnv(t, up)
	env.registerAndConfirm(t)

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

	rid := pendingRequestID(t, env)
	authURL := beginFed(t, env, rid)
	up.setNonceFromAuthURL(t, authURL)
	resp := callbackFed(t, env, stateFromAuthURL(t, authURL))
	_ = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "federated totp challenge")

	// Чужой request_id: 401, challenge жив.
	wrongCode, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	resp = env.postForm(t, "/login/2fa", url.Values{"request_id": {"req-not-mine"}, "code": {wrongCode}})
	_ = bodyOf(t, resp)
	mustStatus(t, resp, http.StatusUnauthorized, "federated totp wrong request id")

	// Верный request_id тем же (не израсходованным) кодом — завершение.
	resp = env.postForm(t, "/login/2fa", url.Values{"request_id": {rid}, "code": {wrongCode}})
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusSeeOther, "federated totp after mismatch")
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/authorize/callback?id="+rid) {
		t.Fatalf("federated totp redirect = %q", loc)
	}
}
