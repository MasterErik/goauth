// Тесты G-6/G-8 в oidc: Prompt/MaxAge в PendingRequest, CompleteSessionLogin,
// WithSessionSubject для prompt=none и гидратация PasswordUserSub для TOTP после рестарта.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	zitoidc "github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/store"
)

func authorizeWithParams(t *testing.T, env *testEnv, extra url.Values) (string, *http.Response) {
	t.Helper()
	q := url.Values{}
	q.Set("client_id", testClientID)
	q.Set("redirect_uri", testRedirect)
	q.Set("response_type", "code")
	q.Set("scope", defaultScopes)
	q.Set("state", testState)
	q.Set("nonce", testNonce)
	q.Set("code_challenge", s256(testVerifier))
	q.Set("code_challenge_method", "S256")
	for k, vals := range extra {
		q[k] = vals
	}
	resp, err := env.client.Get(env.srv.URL + env.endpoints["authorization_endpoint"] + "?" + q.Encode())
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	if strings.HasPrefix(loc, "/login?request_id=") {
		u, err := url.Parse(loc)
		if err != nil {
			t.Fatalf("parse login loc: %v", err)
		}
		return u.Query().Get("request_id"), resp
	}
	return "", resp
}

func TestPendingRequestPromptAndMaxAge(t *testing.T) {
	env := setupEnv(t, 0)
	ctx := context.Background()

	ridDefault, _ := authorizeWithParams(t, env, nil)
	pDef, err := env.storage.PendingRequest(ctx, ridDefault)
	if err != nil {
		t.Fatalf("PendingRequest default: %v", err)
	}
	if len(pDef.Prompt) != 0 || pDef.MaxAge != nil {
		t.Fatalf("default prompt=%v maxAge=%v, want empty/nil", pDef.Prompt, pDef.MaxAge)
	}

	ridPromptLogin, _ := authorizeWithParams(t, env, url.Values{"prompt": {"login"}})
	pLogin, err := env.storage.PendingRequest(ctx, ridPromptLogin)
	if err != nil {
		t.Fatalf("PendingRequest prompt=login: %v", err)
	}
	if len(pLogin.Prompt) != 1 || pLogin.Prompt[0] != "login" || pLogin.MaxAge == nil || *pLogin.MaxAge != 0 {
		t.Fatalf("prompt=login: prompt=%v maxAge=%v", pLogin.Prompt, pLogin.MaxAge)
	}

	ridMaxAge, _ := authorizeWithParams(t, env, url.Values{"max_age": {"300"}})
	pMax, err := env.storage.PendingRequest(ctx, ridMaxAge)
	if err != nil {
		t.Fatalf("PendingRequest max_age=300: %v", err)
	}
	if pMax.MaxAge == nil || *pMax.MaxAge != 300*time.Second {
		t.Fatalf("max_age=300 got %v", pMax.MaxAge)
	}

	// prompt=none без id_token_hint и без сессии -> ErrLoginRequired на /authorize.
	_, respNone := authorizeWithParams(t, env, url.Values{"prompt": {"none"}})
	if respNone.StatusCode != http.StatusFound || !strings.Contains(respNone.Header.Get("Location"), "error=login_required") {
		t.Fatalf("prompt=none without session: status=%d loc=%q", respNone.StatusCode, respNone.Header.Get("Location"))
	}

	// CreateAuthRequest с WithSessionSubject пропускает prompt=none.
	st, err := env.storage.CreateAuthRequest(WithSessionSubject(ctx, env.user.Sub), &zitoidc.AuthRequest{
		ClientID: testClientID, RedirectURI: testRedirect, ResponseType: zitoidc.ResponseTypeCode,
		Scopes: zitoidc.SpaceDelimitedArray{"openid"}, Prompt: zitoidc.SpaceDelimitedArray{"none"},
		CodeChallenge: s256(testVerifier), CodeChallengeMethod: zitoidc.CodeChallengeMethodS256,
	}, "")
	if err != nil {
		t.Fatalf("CreateAuthRequest with session subject: %v", err)
	}
	pNone, err := env.storage.PendingRequest(ctx, st.GetID())
	if err != nil || len(pNone.Prompt) != 1 || pNone.Prompt[0] != "none" {
		t.Fatalf("PendingRequest prompt=none: %+v err=%v", pNone, err)
	}
}

func TestCompleteSessionLogin(t *testing.T) {
	env := setupEnv(t, 0)
	ctx := context.Background()

	rid, _ := authorizeWithParams(t, env, nil)
	res, err := env.storage.CompleteSessionLogin(ctx, rid, env.user.Sub, nil)
	if err != nil {
		t.Fatalf("CompleteSessionLogin: %v", err)
	}
	if res.Status != broker.LoginSuccess || res.SessionToken == "" || res.RefreshToken == "" {
		t.Fatalf("unexpected LoginResult: %+v", res)
	}
	// Повторный вызов на уже завершённый pending-запрос -> ErrRequestDone.
	if _, err := env.storage.CompleteSessionLogin(ctx, rid, env.user.Sub, nil); !errors.Is(err, ErrRequestDone) {
		t.Fatalf("repeat CompleteSessionLogin err=%v, want ErrRequestDone", err)
	}
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK || tr.IDToken == "" {
		t.Fatalf("exchange: status=%d tr=%+v", status, tr)
	}
	idt := parseJWT(t, tr.IDToken)
	verifyJWTSignature(t, idt, env.jwks(t))
	if sub, _ := idt.Claims["sub"].(string); sub != env.user.Sub {
		t.Fatalf("id_token sub=%q, want %q", sub, env.user.Sub)
	}
	if amr := claimList(idt.Claims, "amr"); len(amr) != 0 {
		t.Fatalf("id_token amr=%v, want absent", amr)
	}
	// Неизвестный requestID -> ErrRequestNotFound.
	if _, err := env.storage.CompleteSessionLogin(ctx, "no-such-rid", env.user.Sub, nil); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("unknown rid err=%v, want ErrRequestNotFound", err)
	}
	// Удалённый пользователь -> store.ErrNotFound, запрос остаётся незавершённым.
	ridDel, _ := authorizeWithParams(t, env, nil)
	now := time.Now()
	delUser := env.fake.addUserDirect(store.User{Sub: "deleted-sub", DeletedAt: &now})
	if _, err := env.storage.CompleteSessionLogin(ctx, ridDel, delUser.Sub, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted user err=%v, want store.ErrNotFound", err)
	}
	st, err := env.storage.pendingState(ctx, ridDel)
	if err != nil || st.Done() {
		t.Fatalf("pending request must remain open after deleted user error: err=%v done=%v", err, st.Done())
	}
}

func TestTOTPLoginHydratedAfterRestart(t *testing.T) {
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

	rid, _ := authorizeWithParams(t, env, nil)
	out, err := env.storage.PasswordLogin(ctx, rid, testEmail, testPassword)
	if err != nil || !out.TOTPRequired {
		t.Fatalf("PasswordLogin: out=%+v err=%v", out, err)
	}

	// В authRequestPersist сохранён PasswordUserSub и отсутствуют секреты.
	rawState, err := env.fake.RuntimeState(ctx, store.RuntimeAuthRequest, rid)
	if err != nil {
		t.Fatalf("RuntimeState before restart: %v", err)
	}
	var persisted authRequestPersist
	if err := json.Unmarshal(rawState.Payload, &persisted); err != nil {
		t.Fatalf("unmarshal persist: %v", err)
	}
	if persisted.PasswordUserSub != env.user.Sub || persisted.Done {
		t.Fatalf("persisted PasswordUserSub=%q Done=%v, want sub=%q done=false", persisted.PasswordUserSub, persisted.Done, env.user.Sub)
	}
	if strings.Contains(string(rawState.Payload), enr.Secret) || strings.Contains(string(rawState.Payload), testPassword) {
		t.Fatalf("secret leaked into persisted authRequestPersist: %s", string(rawState.Payload))
	}

	// Имитация рестарта: новый Storage без in-memory st.passwordUser.
	env2 := env.restart(t)
	code2, err := totp.CodeAt(enr.Secret, totp.Timestep(time.Now())+1)
	if err != nil {
		t.Fatal(err)
	}
	out2, err := env2.storage.TOTPLogin(ctx, rid, code2)
	if err != nil || !out2.Done {
		t.Fatalf("TOTPLogin after restart: out=%+v err=%v", out2, err)
	}

	// После завершения PasswordUserSub очищен в персистентном состоянии.
	rawDone, err := env.fake.RuntimeState(ctx, store.RuntimeAuthRequest, rid)
	if err != nil {
		t.Fatalf("RuntimeState after TOTPLogin: %v", err)
	}
	var persistedDone authRequestPersist
	if err := json.Unmarshal(rawDone.Payload, &persistedDone); err != nil {
		t.Fatalf("unmarshal done persist: %v", err)
	}
	if !persistedDone.Done || persistedDone.PasswordUserSub != "" {
		t.Fatalf("after TOTPLogin: Done=%v PasswordUserSub=%q, want true and empty", persistedDone.Done, persistedDone.PasswordUserSub)
	}

	code := env2.callbackCode(t, rid)
	status, tr := env2.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK {
		t.Fatalf("exchange after restart: status=%d tr=%+v", status, tr)
	}
	idt := parseJWT(t, tr.IDToken)
	verifyJWTSignature(t, idt, env2.jwks(t))
	amr := claimList(idt.Claims, "amr")
	if len(amr) != 2 || amr[0] != "pwd" || amr[1] != "otp" {
		t.Fatalf("id_token amr=%v, want [pwd otp]", amr)
	}
}
