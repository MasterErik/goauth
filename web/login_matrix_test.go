// Тесты матрицы HTTP-кодов завершения логина (docs/ARCHITECTURE.md,
// «Матрица ошибок завершения логина»): unit table-driven по хелперам
// (completeResultError, totpStepError) и полный-flow по веткам login2FA
// (no-cookie OIDC) и oauthCallback.
package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/oidc"
)

// TestCompleteResultErrorMatrix — каждая строка матрицы completeResultError.
func TestCompleteResultErrorMatrix(t *testing.T) {
	env := newWebEnv(t)
	wrapped := fmt.Errorf("storage: %w", oidc.ErrRequestNotFound)
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"request done", oidc.ErrRequestDone, http.StatusConflict},
		{"request mismatch", oidc.ErrRequestMismatch, http.StatusConflict},
		{"request not found", oidc.ErrRequestNotFound, http.StatusGone},
		{"password step required", oidc.ErrPasswordStepRequired, http.StatusGone},
		{"invalid login result", oidc.ErrInvalidLoginResult, http.StatusInternalServerError},
		{"wrapped not found", wrapped, http.StatusGone},
		{"other error", fmt.Errorf("boom"), http.StatusInternalServerError},
		{"nil error", nil, http.StatusInternalServerError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			env.server.completeResultError(w, tc.err)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (err %v)", w.Code, tc.want, tc.err)
			}
		})
	}
}

// TestTOTPStepErrorMatrix — неверный код (ErrTOTPInvalid) → 401 challenge
// с живым retry (request_id + challenge в форме), остальное — матрица.
func TestTOTPStepErrorMatrix(t *testing.T) {
	env := newWebEnv(t)
	w := httptest.NewRecorder()
	env.server.totpStepError(w, broker.ErrTOTPInvalid, "rid-1", "chal-1")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("totp invalid: status = %d, want 401", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{"rid-1", "chal-1"} {
		if !regexp.MustCompile(regexp.QuoteMeta(want)).MatchString(body) {
			t.Fatalf("401 page lacks %q (retry would lose challenge)", want)
		}
	}

	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"not found", oidc.ErrRequestNotFound, http.StatusGone},
		{"password step required", oidc.ErrPasswordStepRequired, http.StatusGone},
		{"request done", oidc.ErrRequestDone, http.StatusConflict},
		{"nil (done flag false)", nil, http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			env.server.totpStepError(w, tc.err, "rid", "chal")
			if w.Code != tc.want {
				t.Fatalf("%s: status = %d, want %d", tc.name, w.Code, tc.want)
			}
		})
	}
}

// setupOIDCTOTP подготавливает окружение с локальным пользователем с 2FA,
// начинает OIDC-флоу и проходит password-шаг; возвращает request_id и
// секрет TOTP (2FA-шаг pending, cookie challenge НЕТ; challenge в
// OIDC-ветке живёт на сервере — форма тащит пустой challenge).
func setupOIDCTOTP(t *testing.T) (*webEnv, string, string) {
	t.Helper()
	env := newWebEnv(t)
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
	resp := env.postForm(t, "/login", url.Values{
		"request_id": {rid}, "email": {wEmail}, "password": {wPassword},
	})
	bodyOf(t, resp)
	mustStatus(t, resp, http.StatusOK, "oidc password step totp challenge")
	return env, rid, enr.Secret
}

// TestLogin2FAOIDCMatrix — no-cookie OIDC-ветка login2FA: каждая строка
// матрицы даёт заявленный код (дефект B3: раньше — blanket 200 challenge).
func TestLogin2FAOIDCMatrix(t *testing.T) {
	t.Run("wrong code 401 challenge retry alive", func(t *testing.T) {
		env, rid, _ := setupOIDCTOTP(t)
		resp := env.postForm(t, "/login/2fa", url.Values{
			"request_id": {rid}, "challenge": {""}, "code": {"000000"},
		})
		body := bodyOf(t, resp)
		mustStatus(t, resp, http.StatusUnauthorized, "oidc totp wrong code")
		if !regexp.MustCompile(regexp.QuoteMeta(rid)).MatchString(body) {
			t.Fatalf("401 page lost request_id (retry broken)")
		}
	})

	t.Run("password step required 410", func(t *testing.T) {
		env := newWebEnv(t)
		rid := pendingRequestID(t, env)
		resp := env.postForm(t, "/login/2fa", url.Values{
			"request_id": {rid}, "challenge": {"c"}, "code": {"123456"},
		})
		body := bodyOf(t, resp)
		mustStatus(t, resp, http.StatusGone, "oidc totp no password step")
		if !regexp.MustCompile("Начните вход заново").MatchString(body) {
			t.Fatalf("410 page lacks restart message")
		}
	})

	t.Run("unknown request id 410", func(t *testing.T) {
		env := newWebEnv(t)
		resp := env.postForm(t, "/login/2fa", url.Values{
			"request_id": {"no-such-rid"}, "challenge": {"c"}, "code": {"123456"},
		})
		bodyOf(t, resp)
		mustStatus(t, resp, http.StatusGone, "oidc totp unknown rid")
	})

	t.Run("completed request 409", func(t *testing.T) {
		env, rid, secret := setupOIDCTOTP(t)
		code, err := totp.CodeAt(secret, totp.Timestep(time.Now())+1)
		if err != nil {
			t.Fatalf("code: %v", err)
		}
		resp := env.postForm(t, "/login/2fa", url.Values{
			"request_id": {rid}, "challenge": {""}, "code": {code},
		})
		bodyOf(t, resp)
		mustStatus(t, resp, http.StatusSeeOther, "oidc totp complete")
		// Повтор по завершённому request_id — ErrRequestDone → 409.
		resp = env.postForm(t, "/login/2fa", url.Values{
			"request_id": {rid}, "challenge": {""}, "code": {code},
		})
		bodyOf(t, resp)
		mustStatus(t, resp, http.StatusConflict, "oidc totp after completion")
	})
}

// TestOAuthCallbackBrokerErrorForbidden — ошибка broker в oauthCallback
// (неверный state) остаётся 403 generic.
func TestOAuthCallbackBrokerErrorForbidden(t *testing.T) {
	up := newFakeUpstream(t)
	env := newFedEnv(t, up)
	authURL := beginFed(t, env, "")
	up.setNonceFromAuthURL(t, authURL)
	resp := callbackFed(t, env, "wrong-state")
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusForbidden, "oauth callback bad state")
}
