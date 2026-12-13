// Тесты CompleteLoginWithResult: завершение pending-запроса уже
// финализированным брокером результатом (федеративный путь), негативы
// (ErrRequestDone/ErrRequestNotFound) и переживание «рестарта».
package oidc

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/mastererik/goauth/broker"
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

	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, res); err != nil {
		t.Fatalf("complete with result: %v", err)
	}
	// Повторный вызов — ErrRequestDone.
	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, res); !errors.Is(err, ErrRequestDone) {
		t.Fatalf("repeat complete: err %v, want ErrRequestDone", err)
	}
	// Неизвестный requestID — ErrRequestNotFound.
	if err := env.storage.CompleteLoginWithResult(context.Background(), "no-such-rid", res); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("unknown rid: err %v, want ErrRequestNotFound", err)
	}
	// Запрос действительно Done: код выдаётся и обменивается.
	code := env.callbackCode(t, rid)
	status, tr := env.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("exchange: status %d: %+v", status, tr)
	}
}

func TestCompleteLoginWithResultSurvivesRestart(t *testing.T) {
	env := setupEnv(t, 0)
	rid, resp := env.authorize(t, defaultScopes, s256(testVerifier), "S256")
	if resp.StatusCode != http.StatusFound || rid == "" {
		t.Fatalf("authorize status %d", resp.StatusCode)
	}
	res := finalizeLikeOAuthCallback(t, env)
	if err := env.storage.CompleteLoginWithResult(context.Background(), rid, res); err != nil {
		t.Fatalf("complete with result: %v", err)
	}
	code := env.callbackCode(t, rid)

	env2 := env.restart(t)
	// Снимок (done=true) восстановлен из БД: повторное завершение — ErrRequestDone.
	if err := env2.storage.CompleteLoginWithResult(context.Background(), rid, res); !errors.Is(err, ErrRequestDone) {
		t.Fatalf("complete after restart: err %v, want ErrRequestDone", err)
	}
	// Код, выданный до «рестарта», обменивается (реконструкция из oauth_codes).
	status, tr := env2.exchangeCode(t, code, testVerifier)
	if status != http.StatusOK || tr.RefreshToken == "" {
		t.Fatalf("exchange after restart: status %d: %+v", status, tr)
	}
}
