// E2E-фиделити федеративных сценариев (T-B8): режимы fake upstream
// (/userinfo-довыдача email, plain-OAuth2 без id_token, ротация JWKS
// kid_A->kid_B с kid-miss refetch, error=access_denied) и рестарт-сценарий:
// пересоздание broker+oidc+web на той же БД/listener — персистентный
// pending auth-request завершается CompleteLoginWithResult, код выдаётся.
// Полный прогон: GOAUTH_E2E_DATABASE_URL=... go test -tags e2e ./cmd/...
// (оркестратор, один раз за фазу); сборка: go build/vet -tags e2e.
//go:build e2e

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
)

// providerMapFor — фабрика провайдеров одного upstream для newE2EEnv;
// oidc=false => plain-OAuth2 (идентичность из /userinfo, без id_token).
func providerMapFor(up *fakeSSOUpstream, id string, oidc bool) func(string) map[string]broker.OAuthProvider {
	return func(baseURL string) map[string]broker.OAuthProvider {
		up.mu.Lock()
		up.redirect = baseURL + "/oauth/" + id + "/callback"
		up.mu.Unlock()
		p := broker.OAuthProvider{
			ClientID: up.clientID, ClientSecret: "upstream-secret",
			RedirectURL: up.redirect,
			AuthURL:     up.srv.URL + "/authorize", TokenURL: up.srv.URL + "/token",
			UserInfoURL:          up.srv.URL + "/userinfo",
			Scopes:               []string{"openid", "email"},
			TrustEmailForLinking: true, SubjectAsLocalSub: true,
		}
		if oidc {
			p.OIDC = true
			p.Issuer = up.srv.URL
			p.JWKSURL = up.srv.URL + "/jwks"
		}
		return map[string]broker.OAuthProvider{id: p}
	}
}

// finishFederatedOIDC: loc — Location OP-callback после federatedHop;
// доводит флоу до обмена кода и возвращает ответ /oauth/token.
func finishFederatedOIDC(t *testing.T, e *e2eEnv, loc string) map[string]any {
	t.Helper()
	resp, body := e.do(t, http.MethodGet, loc, nil)
	loc2 := resp.Header.Get("Location")
	if (resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound) ||
		!strings.HasPrefix(loc2, e2eRedirect) {
		t.Fatalf("OP finalize: status %d location %q body %s", resp.StatusCode, loc2, body)
	}
	u, err := url.Parse(loc2)
	if err != nil {
		t.Fatalf("finalize location parse: %v", err)
	}
	if u.Query().Get("state") != "e2e-state" {
		t.Fatalf("state mismatch: %q", loc2)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %q", loc2)
	}
	status, tr, _ := e.postToken(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {e2eRedirect},
		"client_id":     {e2eClientID},
		"code_verifier": {e.verifier},
	})
	if status != http.StatusOK {
		t.Fatalf("token exchange: %d %v", status, tr)
	}
	return tr
}

// TestE2EUpstreamUserInfoEmailOnly: OIDC-провайдер, email есть ТОЛЬКО в
// /userinfo (id_token без email) — брокер дозаполняет email из userinfo,
// sub сверяется, пользователь создаётся с подтверждённым email.
func TestE2EUpstreamUserInfoEmailOnly(t *testing.T) {
	up := newFakeSSOUpstream(t)
	up.mu.Lock()
	up.subject = "userinfo-sub-9"
	up.email = "userinfo-user@example.com"
	up.emailInIDToken = false
	up.mu.Unlock()
	e := newE2EEnv(t, providerMapFor(up, "userinfo-upstream", true))

	e.cookies = map[string]string{}
	rid := e.authorizeStart(t)
	loc := federatedHop(t, e, up, "userinfo-upstream", rid)
	tr := finishFederatedOIDC(t, e, loc)

	access, _ := tr["access_token"].(string)
	verifyWithOPJWKS(t, e, access)
	claims := jwtClaims(t, access)
	if claims["sub"] != "userinfo-sub-9" {
		t.Fatalf("access sub = %v, want userinfo-sub-9", claims["sub"])
	}

	// email разрешён из userinfo: OP userinfo отдаёт его по access-токену.
	uiReq, _ := http.NewRequest(http.MethodGet, e.srvURL+e.endp["userinfo"], nil)
	uiReq.Header.Set("Authorization", "Bearer "+access)
	uiResp, err := e.client.Do(uiReq)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	uiBody, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		t.Fatalf("userinfo: status %d body %s", uiResp.StatusCode, uiBody)
	}
	var ui map[string]any
	if err := json.Unmarshal(uiBody, &ui); err != nil {
		t.Fatalf("userinfo decode: %v", err)
	}
	if ui["email"] != "userinfo-user@example.com" {
		t.Fatalf("userinfo email = %v, want userinfo-user@example.com", ui["email"])
	}

	// Пользователь создан с подтверждённым email (доверенный провайдер).
	var n int
	var verified bool
	if err := setupPool.QueryRow(context.Background(),
		`SELECT COUNT(*), BOOL_OR(email_verified) FROM auth.users WHERE email_normalized = $1`,
		"userinfo-user@example.com").Scan(&n, &verified); err != nil {
		t.Fatalf("query user: %v", err)
	}
	if n != 1 || !verified {
		t.Fatalf("users: n=%d email_verified=%v, want 1/true", n, verified)
	}
}

// TestE2EUpstreamPlainOAuth2: plain-провайдер (OIDC=false, id_token не
// выдаётся) — вход только по /userinfo; sub из userinfo, сессия и профиль.
func TestE2EUpstreamPlainOAuth2(t *testing.T) {
	up := newFakeSSOUpstream(t)
	up.mu.Lock()
	up.subject = "plain-sub-7"
	up.email = "plain-user@example.com"
	up.omitIDToken = true
	up.mu.Unlock()
	e := newE2EEnv(t, providerMapFor(up, "plain-upstream", false))

	e.cookies = map[string]string{}
	rid := e.authorizeStart(t)
	loc := federatedHop(t, e, up, "plain-upstream", rid)
	tr := finishFederatedOIDC(t, e, loc)

	access, _ := tr["access_token"].(string)
	if access == "" {
		t.Fatalf("no access token: %v", tr)
	}
	verifyWithOPJWKS(t, e, access)
	if claims := jwtClaims(t, access); claims["sub"] != "plain-sub-7" {
		t.Fatalf("access sub = %v, want plain-sub-7", claims["sub"])
	}

	// Сессия выдана (cookie пойман в callback): профиль показывает email.
	resp, body := e.do(t, http.MethodGet, "/profile", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "plain-user@example.com") {
		t.Fatalf("profile: status %d body %s", resp.StatusCode, body)
	}
}

// TestE2EUpstreamJWKSRotation: upstream подписывает kid_A, после первой
// выдачи переключается на kid_B. Второй вход в ТОМ ЖЕ брокере: кэш JWKS
// держит только kid_A — kid-miss обязан вызвать refetch (anti-herd 2 с
// соблюдён паузой), вход после ротации успешен.
func TestE2EUpstreamJWKSRotation(t *testing.T) {
	up := newFakeSSOUpstream(t)
	up.mu.Lock()
	up.rotateAfter = 1 // первая выдача kid_A, далее kid_B
	up.mu.Unlock()
	e := newE2EEnv(t, providerMapFor(up, "rotate-upstream", true))

	// Проход 1: kid_A, JWKS закэширован брокером.
	e.cookies = map[string]string{}
	rid := e.authorizeStart(t)
	tr := finishFederatedOIDC(t, e, federatedHop(t, e, up, "rotate-upstream", rid))
	if tr["access_token"] == "" {
		t.Fatalf("pass 1: no access token")
	}
	up.mu.Lock()
	fetches1 := up.jwksFetches
	up.mu.Unlock()
	if fetches1 != 1 {
		t.Fatalf("pass 1 jwks fetches = %d, want 1", fetches1)
	}

	// Anti-herd: refetch по unknown-kid не чаще 1/2 с — ждём.
	time.Sleep(2200 * time.Millisecond)

	// Проход 2: тот же брокер, кэш с kid_A только — kid-miss refetch.
	e.cookies = map[string]string{}
	rid2 := e.authorizeStart(t)
	tr2 := finishFederatedOIDC(t, e, federatedHop(t, e, up, "rotate-upstream", rid2))
	access, _ := tr2["access_token"].(string)
	if access == "" {
		t.Fatalf("pass 2: no access token")
	}
	verifyWithOPJWKS(t, e, access)
	up.mu.Lock()
	fetches2 := up.jwksFetches
	up.mu.Unlock()
	if fetches2 < 2 {
		t.Fatalf("pass 2 jwks fetches = %d, want >=2 (kid-miss refetch)", fetches2)
	}

	// Ротация подтверждена: /jwks сейчас отдаёт kid_B (подписал pass 2).
	jwksResp, err := http.Get(up.srv.URL + "/jwks")
	if err != nil {
		t.Fatalf("upstream jwks: %v", err)
	}
	jwksBody, _ := io.ReadAll(jwksResp.Body)
	_ = jwksResp.Body.Close()
	if !strings.Contains(string(jwksBody), "sso-test-kid-b") {
		t.Fatalf("upstream jwks after rotation: %s", jwksBody)
	}
}

// TestE2EUpstreamAccessDenied: upstream /authorize отвечает отказом —
// callback с error=access_denied (без кода). Гейт: дружественная страница
// ошибки 4xx, без сессии и без созданного пользователя.
func TestE2EUpstreamAccessDenied(t *testing.T) {
	up := newFakeSSOUpstream(t)
	up.mu.Lock()
	up.subject = "denied-sub"
	up.accessDenied = true
	up.mu.Unlock()
	e := newE2EEnv(t, providerMapFor(up, "denied-upstream", true))

	e.cookies = map[string]string{}
	rid := e.authorizeStart(t)

	begin := "/oauth/denied-upstream/begin?request_id=" + url.QueryEscape(rid)
	resp, body := e.do(t, http.MethodGet, begin, nil)
	authURL := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(authURL, up.srv.URL) {
		t.Fatalf("begin: status %d location %q body %s", resp.StatusCode, authURL, body)
	}
	resp, body = e.doAbs(t, http.MethodGet, authURL, nil)
	cbURL := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(cbURL, e.srvURL+"/oauth/denied-upstream/callback") {
		t.Fatalf("upstream authorize: status %d location %q body %s", resp.StatusCode, cbURL, body)
	}
	if u, _ := url.Parse(cbURL); u.Query().Get("error") != "access_denied" || u.Query().Get("code") != "" {
		t.Fatalf("upstream redirect = %q, want error=access_denied without code", cbURL)
	}

	// Callback: дружественный отказ 4xx (не редирект), без деталей.
	resp, body = e.do(t, http.MethodGet, strings.TrimPrefix(cbURL, e.srvURL), nil)
	if resp.StatusCode < 400 || resp.StatusCode > 499 {
		t.Fatalf("callback status = %d, want 4xx error page", resp.StatusCode)
	}
	if !strings.Contains(body, "Вход через провайдера") {
		t.Fatalf("callback body: %s", body)
	}

	// Сессии нет: /profile -> /login.
	resp, _ = e.do(t, http.MethodGet, "/profile", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("profile after denied: status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Пользователь не создан.
	var n int
	if err := setupPool.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM auth.users WHERE sub = $1`, "denied-sub").Scan(&n); err != nil {
		t.Fatalf("query user: %v", err)
	}
	if n != 0 {
		t.Fatalf("denied federation created %d users", n)
	}
}

// --- Рестарт-сценарий (страховка split T-A6) ----------------------------------

// shutdown — «остановка процесса»: drain HTTP первого стека.
func (e *e2eEnv) shutdown(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.srv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

var totpSecretRe = regexp.MustCompile(`<dd><code>([A-Za-z2-7=]+)</code></dd>`)

// parseTOTPSecret — секрет base32 со страницы /profile/totp/setup.
func parseTOTPSecret(t *testing.T, body string) string {
	t.Helper()
	m := totpSecretRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no totp secret in setup page: %s", body)
	}
	return m[1]
}

// totpCode — RFC 6238 (SHA1/30 с/6 цифр), как pquerna/otp по умолчанию.
func totpCode(t *testing.T, secretB32 string, at time.Time) string {
	t.Helper()
	s := strings.ToUpper(strings.TrimRight(secretB32, "="))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	if err != nil {
		t.Fatalf("base32 decode: %v", err)
	}
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(ctr[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff % 1000000
	return fmt.Sprintf("%06d", code)
}

// Рестарт-сценарий на общем TLS-listener: http.Server.Shutdown ждёт
// возврата Serve, Serve завершается только по ошибке Accept. Поэтому
// настоящий listener переживает «рестарт»: единственный accept-цикл
// (acceptPump) владеет ln.Accept, а каждый стек serve-ит на своей
// обёртке (restartListener), чей Close только разблокирует Accept.
type acceptPump struct {
	conns chan net.Conn
	addr  net.Addr
}

func startAcceptPump(ln net.Listener) *acceptPump {
	p := &acceptPump{conns: make(chan net.Conn, 1), addr: ln.Addr()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // listener закрыт (конец теста)
			}
			// Между стеками читателя нет: соединение ждёт в канале,
			// пока очередной стек не начнёт Accept — dial клиента
			// уже завершён на уровне ядра, ожидание прозрачно.
			p.conns <- c
		}
	}()
	return p
}

type restartListener struct {
	pump     *acceptPump
	stop     chan struct{}
	stopOnce sync.Once
}

func newRestartListener(pump *acceptPump) *restartListener {
	return &restartListener{pump: pump, stop: make(chan struct{})}
}

func (l *restartListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.pump.conns:
		return c, nil
	case <-l.stop:
		return nil, errors.New("listener stopped for restart")
	}
}

func (l *restartListener) Close() error {
	l.stopOnce.Do(func() { close(l.stop) })
	return nil
}

func (l *restartListener) Addr() net.Addr { return l.pump.addr }

// TestE2EOPRestartCompletesPendingTOTP: вход внутри OIDC-флоу до 2FA,
// затем «рестарт процесса» — пересоздание broker/oidc/web на той же БД и
// том же listener (тот же issuer). In-memory pendingTOTP теряется
// (документированная семантика: рестарт = повторный логин), pending
// auth-request живёт в БД: повторный password-логин + TOTP завершают его
// через CompleteLoginWithResult, код авторизации выдаётся и обменивается.
func TestE2EOPRestartCompletesPendingTOTP(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", e2eTLSConfig(t))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	baseURL := "https://" + ln.Addr().String()
	t.Cleanup(func() { _ = ln.Close() }) // останавливает acceptPump
	pump := startAcceptPump(ln)
	e := buildE2EEnv(t, newRestartListener(pump), baseURL, nil)

	email := e.registerAndConfirm(t)

	// Прямой логин -> сессия -> включение TOTP -> logout.
	resp, body := e.do(t, http.MethodPost, "/login", url.Values{
		"email": {email}, "password": {e2ePassword},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/profile" {
		t.Fatalf("direct login: status %d location %q body %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	resp, body = e.do(t, http.MethodGet, "/profile/totp/setup", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp setup: status %d body %s", resp.StatusCode, body)
	}
	secret := parseTOTPSecret(t, body)
	enrollStep := time.Now().Unix() / 30
	resp, body = e.do(t, http.MethodPost, "/profile/totp/confirm", url.Values{
		"code": {totpCode(t, secret, time.Now())},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm: status %d body %s", resp.StatusCode, body)
	}
	resp, body = e.do(t, http.MethodPost, "/logout", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: status %d body %s", resp.StatusCode, body)
	}

	// OIDC-флоу до 2FA: pending auth-request персистентен в БД.
	rid := e.authorizeStart(t)
	resp, body = e.do(t, http.MethodPost, "/login", url.Values{
		"email": {email}, "password": {e2ePassword}, "request_id": {rid},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Второй фактор") || !strings.Contains(body, rid) {
		t.Fatalf("login with totp: status %d body %s", resp.StatusCode, body)
	}

	// «Рестарт»: первый стек остановлен, второй — на той же БД/listener.
	e.shutdown(t)
	e2 := buildE2EEnv(t, newRestartListener(pump), baseURL, nil)

	// Память процесса потеряна: password-шаг повторяется на новом стеке,
	// pending auth-request жив (PasswordLogin находит его в БД).
	resp, body = e2.do(t, http.MethodPost, "/login", url.Values{
		"email": {email}, "password": {e2ePassword}, "request_id": {rid},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Второй фактор") {
		t.Fatalf("login after restart: status %d body %s", resp.StatusCode, body)
	}

	// Завершение 2FA: CompleteLoginWithResult погашает персистентный pending.
	// Anti-replay TOTP: код шага активации уже потрачен — ждём СЛЕДУЮЩИЙ
	// time-step и подаём свежий код (не ослабление — семантика anti-replay).
	for time.Now().Unix()/30 <= enrollStep {
		time.Sleep(500 * time.Millisecond)
	}
	resp, body = e2.do(t, http.MethodPost, "/login/2fa", url.Values{
		"code": {totpCode(t, secret, time.Now())}, "request_id": {rid},
	})
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, e2.endp["authorize"]+"/callback") {
		t.Fatalf("login/2fa after restart: status %d location %q body %s", resp.StatusCode, loc, body)
	}
	resp, body = e2.do(t, http.MethodGet, loc, nil)
	loc2 := resp.Header.Get("Location")
	if (resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound) ||
		!strings.HasPrefix(loc2, e2eRedirect) {
		t.Fatalf("OP callback after restart: status %d location %q body %s", resp.StatusCode, loc2, body)
	}
	u, err := url.Parse(loc2)
	if err != nil {
		t.Fatalf("callback location parse: %v", err)
	}
	if u.Query().Get("state") != "e2e-state" {
		t.Fatalf("state mismatch: %q", loc2)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %q", loc2)
	}

	// Код авторизации валиден: обмен с PKCE вернёт токены.
	status, tr, _ := e2.postToken(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {e2eRedirect},
		"client_id":     {e2eClientID},
		"code_verifier": {e.verifier}, // challenge принадлежит rid из authorizeStart первого стека
	})
	if status != http.StatusOK {
		t.Fatalf("token exchange after restart: %d %v", status, tr)
	}
	access, _ := tr["access_token"].(string)
	if access == "" {
		t.Fatalf("no access token: %v", tr)
	}
	verifyWithOPJWKS(t, e2, access)
}
