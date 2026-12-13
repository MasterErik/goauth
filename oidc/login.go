// Login-seam для web-слоя (этап 6): zitadel только редиректит браузер
// на LoginURL с request_id; аутентификацию выполняет страница логина,
// вызывая эти методы Storage поверх broker-примитивов этапа 4
// (VerifyPassword → при TOTP VerifyTOTP → FinalizeLogin).
//
// Web НЕ должен вызывать broker.Login/CompleteTOTPLogin напрямую для
// OIDC-флоу: Login создал бы сессию+семью в обход pending-запроса.
// После Done web ставит cookie сессии из LoginOutcome.Result.SessionToken
// (__Host-, этап 6) и редиректит браузер на
// op.AuthCallbackURL(provider)(ctx, requestID).
package oidc

import (
	"context"
	"fmt"
	"time"

	"github.com/mastererik/goauth/broker"
)

// AMR-значения (OIDC стандарт: pwd — пароль, otp — одноразовый код).
const (
	amrPassword = "pwd"
	amrOTP      = "otp"
)

// LoginOutcome — исход шага логина.
type LoginOutcome struct {
	// Done — аутентификация завершена, Result валиден.
	Done bool
	// TOTPRequired — пароль принят, нужен второй фактор (TOTPLogin).
	TOTPRequired bool
	// User — аутентифицированный (после пароля) пользователь.
	User broker.AuthenticatedUser
	// Result — только при Done: сессия+refresh-семья созданы брокером.
	Result broker.LoginResult
}

// PendingAuthRequest — снимок pending-авторизации для страницы логина.
type PendingAuthRequest struct {
	ID        string
	ClientID  string
	Scopes    []string
	LoginHint string
	Subject   string // sub из id_token_hint, если был (может быть пусто)
	CreatedAt time.Time
	ExpiresAt time.Time
}

// PendingRequest возвращает снимок pending auth-request по ID (память,
// при заданном Runtime — и БД: страница логина работает после рестарта).
func (s *Storage) PendingRequest(ctx context.Context, requestID string) (PendingAuthRequest, error) {
	st, err := s.lookupPending(ctx, requestID)
	if err != nil {
		return PendingAuthRequest{}, err
	}
	return PendingAuthRequest{
		ID:        st.id,
		ClientID:  st.req.ClientID,
		Scopes:    st.GetScopes(),
		LoginHint: st.req.LoginHint,
		Subject:   st.GetSubject(),
		CreatedAt: st.createdAt,
		ExpiresAt: st.createdAt.Add(s.cfg.authReqTTL),
	}, nil
}

func (s *Storage) pendingState(ctx context.Context, requestID string) (*authRequestState, error) {
	return s.lookupPending(ctx, requestID)
}

// PasswordLogin — шаг 1: проверка пароля брокером. При включённом TOTP
// финализации нет (TOTPRequired=true): второй фактор — TOTPLogin.
func (s *Storage) PasswordLogin(ctx context.Context, requestID, email, password string) (LoginOutcome, error) {
	if s.cfg.cfg.Broker == nil {
		return LoginOutcome{}, ErrNoBroker
	}
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return LoginOutcome{}, err
	}
	if st.Done() {
		return LoginOutcome{}, ErrRequestDone
	}
	user, err := s.cfg.cfg.Broker.VerifyPassword(ctx, email, password)
	if err != nil {
		return LoginOutcome{}, err
	}
	if user.TotpEnabled {
		st.mu.Lock()
		st.passwordUser = &user
		st.mu.Unlock()
		return LoginOutcome{TOTPRequired: true, User: user}, nil
	}
	res, err := s.completeLogin(ctx, st, user, []string{amrPassword})
	if err != nil {
		return LoginOutcome{}, err
	}
	return LoginOutcome{Done: true, User: user, Result: res}, nil
}

// TOTPLogin — шаг 2: второй фактор после PasswordLogin с TOTPRequired.
// Неудачный код challenge не сжигает (lockout защищает broker/internal/totp).
func (s *Storage) TOTPLogin(ctx context.Context, requestID, code string) (LoginOutcome, error) {
	if s.cfg.cfg.Broker == nil {
		return LoginOutcome{}, ErrNoBroker
	}
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return LoginOutcome{}, err
	}
	if st.Done() {
		return LoginOutcome{}, ErrRequestDone
	}
	st.mu.Lock()
	pu := st.passwordUser
	st.mu.Unlock()
	if pu == nil {
		return LoginOutcome{}, ErrPasswordStepRequired
	}
	user, err := s.cfg.cfg.Broker.VerifyTOTP(ctx, pu.Sub, code)
	if err != nil {
		return LoginOutcome{}, err
	}
	res, err := s.completeLogin(ctx, st, user, []string{amrPassword, amrOTP})
	if err != nil {
		return LoginOutcome{}, err
	}
	return LoginOutcome{Done: true, User: user, Result: res}, nil
}

// CompleteLogin — завершение для уже полностью аутентифицированного
// пользователя (федеративный логин/SSO из web после собственной проверки,
// включая 2FA при необходимости). ВНИМАНИЕ: как broker.FinalizeLogin,
// второй фактор здесь НЕ проверяется — ответственность вызывающего.
func (s *Storage) CompleteLogin(ctx context.Context, requestID string, user broker.AuthenticatedUser) (broker.LoginResult, error) {
	return s.CompleteLoginWithAMR(ctx, requestID, user, nil)
}

// CompleteLoginWithAMR — CompleteLogin с явными amr для id_token.
func (s *Storage) CompleteLoginWithAMR(ctx context.Context, requestID string, user broker.AuthenticatedUser, amr []string) (broker.LoginResult, error) {
	if s.cfg.cfg.Broker == nil {
		return broker.LoginResult{}, ErrNoBroker
	}
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return broker.LoginResult{}, err
	}
	if st.Done() {
		return broker.LoginResult{}, ErrRequestDone
	}
	return s.completeLogin(ctx, st, user, amr)
}

// markDoneAndPersist — общий finish-путь: помечает pending-запрос done,
// фиксирует subject, auth_time и amr, сохраняет результат и персистит
// снимок. amr копируется (слайс не делится с вызывающим). Вызов на уже
// завершённом запросе — ErrRequestDone. persistAuthRequest строго вне st.mu.
func (s *Storage) markDoneAndPersist(ctx context.Context, st *authRequestState, res broker.LoginResult, subject string, amr []string) error {
	st.mu.Lock()
	if st.done {
		st.mu.Unlock()
		return ErrRequestDone
	}
	st.subject = subject
	st.done = true
	st.authTime = s.cfg.now()
	st.amr = append([]string(nil), amr...)
	st.login = &res
	// passwordUser больше не нужен: повторные шаги закрывает Done.
	st.passwordUser = nil
	st.mu.Unlock()
	// Персистим снимок (done=true, без login-результата — секреты в БД
	// не попадают); при рестарте между логином и кодом обмен кода
	// реконструируется из строки oauth_codes.
	if err := s.persistAuthRequest(ctx, st); err != nil {
		return fmt.Errorf("oidc: persist auth request: %w", err)
	}
	return nil
}

// CompleteLoginWithResult — завершение pending-запроса результатом,
// УЖЕ финализированным брокером (HandleOAuthCallback создаёт сессию и
// refresh-семью внутри finishLogin). amr — значения для id_token
// ([]string{"otp"} при федеративном логине с TOTP, nil — без 2FA).
// Guards до markDoneAndPersist: res.Status != LoginSuccess →
// ErrInvalidLoginResult; непустой res.OIDCRequestID != requestID →
// ErrRequestMismatch (результат «чужого» запроса не завершает этот).
// Повторный вызов — ErrRequestDone.
func (s *Storage) CompleteLoginWithResult(ctx context.Context, requestID string, res broker.LoginResult, amr []string) error {
	st, err := s.pendingState(ctx, requestID)
	if err != nil {
		return err
	}
	if st.Done() {
		return ErrRequestDone
	}
	if res.Status != broker.LoginSuccess {
		return ErrInvalidLoginResult
	}
	if res.OIDCRequestID != "" && res.OIDCRequestID != requestID {
		return ErrRequestMismatch
	}
	return s.markDoneAndPersist(ctx, st, res, res.User.Sub, amr)
}

func (s *Storage) completeLogin(ctx context.Context, st *authRequestState, user broker.AuthenticatedUser, amr []string) (broker.LoginResult, error) {
	res, err := s.cfg.cfg.Broker.FinalizeLogin(ctx, user)
	if err != nil {
		return broker.LoginResult{}, fmt.Errorf("oidc: finalize login: %w", err)
	}
	if err := s.markDoneAndPersist(ctx, st, res, user.Sub, amr); err != nil {
		return broker.LoginResult{}, err
	}
	return res, nil
}
