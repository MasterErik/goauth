package web

// Fake-тест потребительских интерфейсов Config (T-A7): Server работает
// поверх BrokerService/LoginSeam, а не только конкретных типов.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/oidc"
)

// fakeBroker — неполная fake: встраивает интерфейс (неожиданный вызов —
// паника с внятным именем), переопределяет только тестируемые методы.
type fakeBroker struct {
	BrokerService
	login         func(ctx context.Context, email, password string) (broker.LoginResult, error)
	completeTOTP  func(ctx context.Context, challenge, code string) (broker.LoginResult, error)
	completeCalls int
}

func (f *fakeBroker) Login(ctx context.Context, email, password string) (broker.LoginResult, error) {
	if f.login == nil {
		panic("fakeBroker.Login: unexpected call")
	}
	return f.login(ctx, email, password)
}

func (f *fakeBroker) CompleteTOTPLogin(ctx context.Context, challenge, code string) (broker.LoginResult, error) {
	if f.completeTOTP == nil {
		panic("fakeBroker.CompleteTOTPLogin: unexpected call")
	}
	f.completeCalls++
	return f.completeTOTP(ctx, challenge, code)
}

// fakeSeam — аналогично: неполная fake LoginSeam.
type fakeSeam struct {
	LoginSeam
	pending func(ctx context.Context, requestID string) (oidc.PendingAuthRequest, error)
}

func (f *fakeSeam) PendingRequest(ctx context.Context, requestID string) (oidc.PendingAuthRequest, error) {
	if f.pending == nil {
		panic("fakeSeam.PendingRequest: unexpected call")
	}
	return f.pending(ctx, requestID)
}

// newFakeInterfaceEnv собирает web.Config с fake BrokerService/LoginSeam
// поверх стандартного тестового окружения (реальные зависимости остаются
// только там, где fake не участвует в ветке: Provider/Sessions/Users).
func newFakeInterfaceEnv(t *testing.T, fb *fakeBroker, fs *fakeSeam) *webEnv {
	t.Helper()
	env := newWebEnvWebOpt(t, nil, func(cfg *Config) {
		cfg.Broker = fb
		cfg.Storage = fs
	})
	return env
}

// Тест ветки прямого (не-OIDC) login2FA: broker CompleteTOTPLogin финализирует,
// сервер ставит сессионную cookie и редиректит на /profile, challenge-cookie
// очищается. Storage не вызывается вовсе.
func TestLogin2FADirectViaFakeInterfaces(t *testing.T) {
	want := broker.LoginResult{
		Status:        broker.LoginSuccess,
		SessionToken:  "fake-session-token",
		SessionExpiry: time.Now().Add(time.Hour),
	}
	challengeSeen, codeSeen := "", ""
	fb := &fakeBroker{
		completeTOTP: func(_ context.Context, challenge, code string) (broker.LoginResult, error) {
			challengeSeen, codeSeen = challenge, code
			return want, nil
		},
	}
	fs := &fakeSeam{} // любой вызов seam-метода => паника и провал теста
	env := newFakeInterfaceEnv(t, fb, fs)

	// Шаг 1: логин с TOTP-прерыванием ставит challenge-cookie.
	fb.login = func(context.Context, string, string) (broker.LoginResult, error) {
		return broker.LoginResult{Status: broker.LoginTOTPRequired, TOTPChallenge: "ch-123"}, nil
	}
	resp, err := env.client.PostForm(env.srv.URL+"/login", url.Values{
		"email": {"user@example.com"}, "password": {"pw"},
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want 200 (2fa page)", resp.StatusCode)
	}

	// Шаг 2: код второго фактора — прямой путь (challenge из cookie).
	req, err := http.NewRequest(http.MethodPost, env.srv.URL+"/login/2fa",
		strings.NewReader(url.Values{"code": {"123456"}}.Encode()))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: totpChallengeCookieName, Value: "ch-123"})
	resp2, err := env.client.Do(req)
	if err != nil {
		t.Fatalf("login/2fa: %v", err)
	}
	defer resp2.Body.Close()

	if resp2.StatusCode != http.StatusSeeOther {
		t.Fatalf("login/2fa status = %d, want 303", resp2.StatusCode)
	}
	if loc := resp2.Header.Get("Location"); loc != "/profile" {
		t.Fatalf("Location = %q, want /profile", loc)
	}
	if challengeSeen != "ch-123" || codeSeen != "123456" {
		t.Fatalf("broker got challenge=%q code=%q", challengeSeen, codeSeen)
	}
	if fb.completeCalls != 1 {
		t.Fatalf("CompleteTOTPLogin calls = %d, want 1", fb.completeCalls)
	}
	// Challenge-cookie должна быть очищена (MaxAge < 0).
	cleared := false
	for _, c := range resp2.Cookies() {
		if c.Name == totpChallengeCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("challenge cookie not cleared: %v", resp2.Cookies())
	}
}

// Тест ветки loginSubmit с невалидными данными брокера: generic 401 через
// fake (интерфейсный путь), без утечки деталей.
func TestLoginSubmitGenericFailureViaFakeInterfaces(t *testing.T) {
	fb := &fakeBroker{
		login: func(context.Context, string, string) (broker.LoginResult, error) {
			return broker.LoginResult{}, errors.New("internal detail must not leak")
		},
	}
	env := newFakeInterfaceEnv(t, fb, &fakeSeam{})

	resp, err := env.client.PostForm(env.srv.URL+"/login", url.Values{
		"email": {"user@example.com"}, "password": {"wrong"},
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	body := func() string {
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		return string(b)
	}()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if strings.Contains(body, "internal detail") {
		t.Fatalf("internal error leaked to response")
	}
}
