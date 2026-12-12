// E2E-тест: реальный стек (postgres store + broker + zitadel OP + web
// handlers) на одноразовой БД goauth_test_web через HTTP: регистрация +
// подтверждение email -> логин -> /authorize с PKCE S256 -> код ->
// /oauth/token -> refresh -> userinfo -> logout.
// Запуск: GOAUTH_E2E_DATABASE_URL=... go test -tags e2e -count=1 ./cmd/...
// Без переменной при теге — обязательное падение (t.Fatal, не skip).
//go:build e2e

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mastererik/goauth/broker"
	icrypto "github.com/mastererik/goauth/internal/crypto"
	"github.com/mastererik/goauth/oidc"
	"github.com/mastererik/goauth/store/postgres"
	"github.com/mastererik/goauth/web"
)

const (
	e2eClientID   = "e2e-client"
	e2eRedirect   = "https://app.example/cb"
	e2ePostLogout = "https://app.example/signed-out"
	e2eScopes     = "openid profile email offline_access"
	e2ePassword   = "e2e-Passw0rd!x"
	schemaPath    = "../../db/schema.sql"
)

// captureMailer — Mailer без SMTP: письма складываются в слайс.
type captureMailer struct{ mu chan string }

func newCaptureMailer() *captureMailer { return &captureMailer{mu: make(chan string, 16)} }

func (m *captureMailer) SendEmailConfirmation(_ context.Context, _ string, link string) error {
	m.mu <- link
	return nil
}

func (m *captureMailer) SendPasswordReset(_ context.Context, _ string, _ string) error { return nil }

var db *postgres.DB
var setupPool *pgxpool.Pool

func TestMain(m *testing.M) {
	dsn := os.Getenv("GOAUTH_E2E_DATABASE_URL")
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "GOAUTH_E2E_DATABASE_URL обязателен для -tags e2e")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var err error
	db, err = postgres.Open(ctx, dsn, postgres.PoolConfig{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "open: %v\n", err)
		os.Exit(1)
	}
	if err := setupSchema(dsn); err != nil {
		fmt.Fprintf(os.Stderr, "schema: %v\n", err)
		_ = db.Close()
		os.Exit(1)
	}
	code := m.Run()
	_ = db.Close()
	setupPool.Close()
	os.Exit(code)
}

// setupSchema: одноразовая тестовая БД — схема auth пересоздаётся с нуля,
// регистрируется OIDC-клиент (вставка клиентов в store-интерфейсе нет).
func setupSchema(dsn string) error {
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		return fmt.Errorf("setup pool: %w", err)
	}
	setupPool = pool
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := pool.Exec(ctx, `DROP SCHEMA IF EXISTS auth CASCADE`); err != nil {
		return fmt.Errorf("drop schema: %w", err)
	}
	sqlBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	if _, err := pool.Exec(ctx, string(sqlBytes)); err != nil {
		return fmt.Errorf("exec schema: %w", err)
	}
	_, err = pool.Exec(ctx, `INSERT INTO auth.clients (client_id, redirect_uris, post_logout_redirect_uris)
		VALUES ($1, $2, $3)`,
		e2eClientID, []string{e2eRedirect}, []string{e2ePostLogout})
	if err != nil {
		return fmt.Errorf("insert client: %w", err)
	}
	return nil
}

// e2eEnv — окружение: реальный web-сервер (web.New + Mount) поверх
// реального postgres-store на эфемерном порту.
type e2eEnv struct {
	srvURL   string
	client   *http.Client
	mailer   *captureMailer
	cookies  map[string]string
	issuer   string
	verifier string
	code     string
	endp     map[string]string
}

func newE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()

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

	mailer := newCaptureMailer()
	bcfg := broker.DefaultConfig()

	// Эфемерный порт: BaseURL/Issuer известны до сборки стека. zitadel
	// требует issuer с https — генерируем самоподписанный сертификат.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", e2eTLSConfig(t))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	baseURL := "https://" + ln.Addr().String()

	bcfg.BaseURL = baseURL
	bcfg.Mailer = mailer
	bcfg.Users = db
	bcfg.Sessions = db
	bcfg.Refresh = db
	bcfg.EmailTokens = db
	bcfg.Totp = db
	bcfg.BackupCodes = db
	bcfg.Federated = db
	bcfg.Hasher = hasher
	bcfg.Keyring = kr
	svc, err := broker.NewAuthService(bcfg)
	if err != nil {
		t.Fatalf("broker: %v", err)
	}
	provider, storage, err := oidc.NewProvider(context.Background(), oidc.Config{
		Issuer:    baseURL,
		LoginURL:  "/login",
		Broker:    svc,
		Users:     db,
		Clients:   db,
		Keys:      db,
		Ephemeral: db,
		Sessions:  db,
		Refresh:   db,
		Runtime:   db,
		Keyring:   kr,
	})
	if err != nil {
		t.Fatalf("oidc provider: %v", err)
	}
	server, err := web.New(web.Config{
		Broker: svc, Provider: provider, Storage: storage,
		Sessions: db, Users: db, SessionToucher: db,
		BaseURL: baseURL,
	})
	if err != nil {
		t.Fatalf("web server: %v", err)
	}
	mux := http.NewServeMux()
	server.Mount(mux)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shCancel()
		_ = srv.Shutdown(shCtx)
	})

	env := &e2eEnv{
		srvURL: baseURL,
		client: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // самоподписанный серт тестового стенда
			},
			// Не следуем редиректам: каждый hop проверяем вручную.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		mailer:  mailer,
		cookies: map[string]string{},
		issuer:  baseURL,
	}

	// Discovery: фактические пути OP-эндпоинтов.
	body, err := env.fetchBody(t, "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("discovery decode: %v", err)
	}
	env.endp = map[string]string{}
	for key, field := range map[string]string{
		"authorize": "authorization_endpoint",
		"token":     "token_endpoint",
		"userinfo":  "userinfo_endpoint",
	} {
		v, _ := doc[field].(string)
		u, err := url.Parse(v)
		if err != nil || u.Path == "" {
			t.Fatalf("discovery %s = %q", field, v)
		}
		env.endp[key] = u.Path
	}
	return env
}

// fetchBody: GET с cookies env, возвращает тело (без обработки redirects).
func (e *e2eEnv) fetchBody(t *testing.T, path string) (string, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.srvURL+path, nil)
	if err != nil {
		return "", err
	}
	for name, val := range e.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: val})
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: status %d", path, resp.StatusCode)
	}
	return string(raw), nil
}

// e2eTLSConfig: self-signed сертификат на 127.0.0.1 для https-стенда.
func e2eTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("tls key: %v", err)
	}
	tpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("tls cert: %v", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}}}
}

// do выполняет HTTP-запрос, подставляя накопленные cookies и запоминая
// новые Set-Cookie (на http-стенде cookies Secure браузерный jar не
// отправит, поэтому ведём свою карту).
func (e *e2eEnv) do(t *testing.T, method, path string, form url.Values) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, e.srvURL+path, body)
	if err != nil {
		t.Fatalf("new request %s: %v", path, err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, val := range e.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: val})
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	for _, c := range resp.Cookies() {
		if c.Value == "" {
			delete(e.cookies, c.Name)
		} else {
			e.cookies[c.Name] = c.Value
		}
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", path, err)
	}
	_ = resp.Body.Close()
	return resp, string(raw)
}

func (e *e2eEnv) registerAndConfirm(t *testing.T) string {
	t.Helper()
	email := fmt.Sprintf("e2e-%d@example.com", time.Now().UnixNano())
	resp, body := e.do(t, http.MethodPost, "/register", url.Values{
		"email": {email}, "password": {e2ePassword}, "password2": {e2ePassword},
	})
	if resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusOK {
		t.Fatalf("register: status %d body %s", resp.StatusCode, body)
	}
	select {
	case link := <-e.mailer.mu:
		u, err := url.Parse(link)
		if err != nil {
			t.Fatalf("confirm link parse: %v", err)
		}
		token := u.Query().Get("token")
		if token == "" {
			t.Fatalf("no token in confirm link %q", link)
		}
		resp, body := e.do(t, http.MethodGet, "/confirm-email?token="+url.QueryEscape(token), nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("confirm: status %d body %s", resp.StatusCode, body)
		}
		return email
	case <-time.After(5 * time.Second):
		t.Fatalf("no confirmation mail captured")
		return ""
	}
}

// authorizeStart: GET /authorize с PKCE S256 -> редирект на /login?request_id.
func (e *e2eEnv) authorizeStart(t *testing.T) string {
	t.Helper()
	verifier := make([]byte, 32)
	if _, err := rand.Read(verifier); err != nil {
		t.Fatalf("verifier: %v", err)
	}
	vStr := base64.RawURLEncoding.EncodeToString(verifier)
	sum := sha256.Sum256([]byte(vStr))
	q := url.Values{}
	q.Set("client_id", e2eClientID)
	q.Set("redirect_uri", e2eRedirect)
	q.Set("response_type", "code")
	q.Set("scope", e2eScopes)
	q.Set("state", "e2e-state")
	q.Set("nonce", "e2e-nonce")
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	resp, body := e.do(t, http.MethodGet, e.endp["authorize"]+"?"+q.Encode(), nil)
	loc := resp.Header.Get("Location")
	if (resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound) ||
		!strings.Contains(loc, "/login") {
		t.Fatalf("authorize: status %d location %q body %s", resp.StatusCode, loc, body)
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("login location parse: %v", err)
	}
	rid := u.Query().Get("request_id")
	if rid == "" {
		t.Fatalf("no request_id in %q", loc)
	}
	e.verifier = vStr
	return rid
}

func (e *e2eEnv) loginOIDC(t *testing.T, rid, email string) {
	t.Helper()
	resp, body := e.do(t, http.MethodPost, "/login", url.Values{
		"email": {email}, "password": {e2ePassword}, "request_id": {rid},
	})
	// После логина: 303 на authorization callback (?id=...), затем OP
	// выдаёт 303 на redirect_uri с code. Возвращаем последний Location.
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound {
		t.Fatalf("login oidc: status %d body %s", resp.StatusCode, body)
	}
	resp, body = e.do(t, http.MethodGet, loc, nil)
	loc2 := resp.Header.Get("Location")
	if (resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound) ||
		!strings.HasPrefix(loc2, e2eRedirect) {
		t.Fatalf("auth callback: status %d location %q body %s", resp.StatusCode, loc2, body)
	}
	u, err := url.Parse(loc2)
	if err != nil {
		t.Fatalf("callback location parse: %v", err)
	}
	if u.Query().Get("state") != "e2e-state" {
		t.Fatalf("state mismatch in callback %q", loc2)
	}
	e.code = u.Query().Get("code")
	if e.code == "" {
		t.Fatalf("no code in callback %q", loc2)
	}
}

func (e *e2eEnv) postToken(t *testing.T, form url.Values) (int, map[string]any, http.Header) {
	t.Helper()
	resp, body := e.do(t, http.MethodPost, e.endp["token"], form)
	var tr map[string]any
	if err := json.Unmarshal([]byte(body), &tr); err != nil {
		t.Fatalf("token decode (%d): %v: %s", resp.StatusCode, err, body)
	}
	return resp.StatusCode, tr, resp.Header
}

// --- Тест полного потока ------------------------------------------------------

func TestE2EFullFlow(t *testing.T) {
	e := newE2EEnv(t)
	email := e.registerAndConfirm(t)

	// Логин внутри OIDC-флоу: /authorize -> /login (request_id) -> code.
	rid := e.authorizeStart(t)
	e.loginOIDC(t, rid, email)

	// /oauth/token: обмен кода.
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {e.code},
		"redirect_uri":  {e2eRedirect},
		"client_id":     {e2eClientID},
		"code_verifier": {e.verifier},
	}
	status, tr, hdr := e.postToken(t, form)
	if status != http.StatusOK {
		t.Fatalf("token exchange: %d %v", status, tr)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("token cache-control = %q", hdr.Get("Cache-Control"))
	}
	access, _ := tr["access_token"].(string)
	refresh, _ := tr["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("token response missing tokens: %v", tr)
	}

	// typ=JWT — документированное отклонение zitadel (RFC 9068 at+jwt).
	h := jwtHeader(t, access)
	if h["typ"] != "JWT" {
		t.Fatalf("access token typ = %v, want JWT", h["typ"])
	}

	// iss/aud из конфига; sub — непрозрачный, не числовой users.id.
	claims := jwtClaims(t, access)
	if claims["iss"] != e.issuer {
		t.Fatalf("iss = %v, want %v", claims["iss"], e.issuer)
	}
	aud := fmt.Sprintf("%v", claims["aud"])
	if !strings.Contains(aud, e.issuer) {
		t.Fatalf("aud = %v, want to contain %v", claims["aud"], e.issuer)
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		t.Fatalf("sub missing in access token")
	}
	var userID int64
	err := setupPool.QueryRow(context.Background(),
		`SELECT id FROM auth.users WHERE email_normalized = $1`, email).Scan(&userID)
	if err != nil {
		t.Fatalf("query user id: %v", err)
	}
	if sub == fmt.Sprintf("%d", userID) {
		t.Fatalf("sub must be opaque, got numeric users.id %d", userID)
	}

	// userinfo поверх access-токена.
	req, _ := http.NewRequest(http.MethodGet, e.srvURL+e.endp["userinfo"], nil)
	req.Header.Set("Authorization", "Bearer "+access)
	for name, val := range e.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: val})
	}
	uiResp, err := e.client.Do(req)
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
	if ui["sub"] != sub {
		t.Fatalf("userinfo sub = %v, want %v", ui["sub"], sub)
	}

	// refresh-грант.
	rform := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refresh},
		"client_id":     {e2eClientID},
	}
	status, tr2, _ := e.postToken(t, rform)
	if status != http.StatusOK {
		t.Fatalf("refresh: %d %v", status, tr2)
	}
	if tr2["access_token"] == "" || tr2["refresh_token"] == tr["refresh_token"] {
		t.Fatalf("refresh not rotated: %v", tr2)
	}

	// logout: POST /logout отзывает сессию; повторный GET /profile -> /login.
	resp, body := e.do(t, http.MethodPost, "/logout", url.Values{})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: status %d body %s", resp.StatusCode, body)
	}
	resp, _ = e.do(t, http.MethodGet, "/profile", nil)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || loc != "/login" {
		t.Fatalf("profile after logout: status %d location %q", resp.StatusCode, loc)
	}
}

func jwtHeader(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("jwt header decode: %v", err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatalf("jwt header json: %v", err)
	}
	return h
}

func jwtClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("jwt claims decode: %v", err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("jwt claims json: %v", err)
	}
	return c
}
