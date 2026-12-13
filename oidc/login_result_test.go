// Тесты CompleteLoginWithResult: завершение pending-запроса уже
// финализированным брокером результатом (федеративный путь), негативы
// (ErrRequestDone/ErrRequestNotFound) и переживание «рестарта».
package oidc

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/internal/totp"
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
// persist ровно один раз.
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
	// 1 persist при создании + 1 на finish-путь (TOTPLogin).
	if got := env.fake.authRequestPersists(); got != 2 {
		t.Fatalf("auth request persists=%d, want 2", got)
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
