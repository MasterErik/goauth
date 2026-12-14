// Handlers: login (прямой + OIDC request_id), 2FA, register, подтверждение
// email, сброс/смена пароля, профиль, TOTP-активация, logout, OAuth.
// Наружу — generic-сообщения; детали ошибок в slog.
package web

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mastererik/goauth/broker"
	"github.com/mastererik/goauth/oidc"
	"github.com/mastererik/goauth/store"
)

// ErrInvalidConfig — конфигурация Server невалидна.
var ErrInvalidConfig = errors.New("web: invalid config")

const maxTokenLen = 512

func formString(r *http.Request, name string, maxLen int) string {
	v := r.PostFormValue(name)
	v = strings.TrimSpace(v)
	if len(v) > maxLen {
		return v[:maxLen]
	}
	return v
}

// isMaxBytesError — тело превысило лимит MaxBytesReader.
func isMaxBytesError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

// parsePost парсит форму (MaxBytesReader уже стоит на POST).
// Oversized body → 413 (*http.MaxBytesError), прочие ошибки формы → 400.
func parsePost(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		if isMaxBytesError(err) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

// redirectSeeOther — POST/redirect/GET.
func redirectSeeOther(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// --- login ----------------------------------------------------------------------

// loginPage: прямой логин или страница OIDC-флоу (request_id из /authorize).
func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	data := pageData{Title: "Вход", OAuthProviders: s.cfg.cfg.OAuthProviders}
	if rid := r.URL.Query().Get("request_id"); rid != "" {
		p, err := s.cfg.cfg.Storage.PendingRequest(r.Context(), rid)
		if err != nil {
			s.renderPage(w, http.StatusGone, "message.html", pageData{
				Title: "Вход истёк", Text: "Запрос авторизации не найден или истёк. Начните вход заново.",
			})
			return
		}
		data.RequestID = rid
		data.ClientID = p.ClientID
		data.Scopes = strings.Join(p.Scopes, " ")
	}
	s.renderPage(w, http.StatusOK, "login.html", data)
}

// loginSubmit: request_id => login-seam OP; иначе прямой broker.Login.
func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	if !parsePost(w, r) {
		return
	}
	email := formString(r, "email", 254)
	password := formString(r, "password", 1024)
	requestID := formString(r, "request_id", 256)

	if !s.allowIdentity(email) {
		retryAfter(w)
		return
	}
	ctx := r.Context()

	if requestID != "" {
		out, err := s.cfg.cfg.Storage.PasswordLogin(ctx, requestID, email, password)
		switch {
		case err != nil && (errors.Is(err, oidc.ErrRequestDone) || errors.Is(err, oidc.ErrPasswordStepRequired)):
			s.renderPage(w, http.StatusConflict, "message.html", pageData{
				Title: "Вход уже выполнен", Text: "Запрос авторизации уже завершён. Начните вход заново.",
			})
			return
		case err != nil && errors.Is(err, oidc.ErrRequestNotFound):
			s.renderPage(w, http.StatusGone, "message.html", pageData{
				Title: "Вход истёк", Text: "Запрос авторизации не найден или истёк. Начните вход заново.",
			})
			return
		case err != nil:
			s.loginFailed(w, r, requestID, email)
			return
		case out.TOTPRequired:
			s.totpChallengePage(w, requestID, out.Result.TOTPChallenge)
			return
		case out.Done:
			// Ротация сессии: свежая строка от FinalizeLogin.
			setSessionCookie(w, out.Result.SessionToken, out.Result.SessionExpiry)
			s.authCallbackRedirect(w, r, requestID)
			return
		}
	}

	res, err := s.cfg.cfg.Broker.Login(ctx, email, password)
	if err != nil {
		s.loginFailed(w, r, "", email)
		return
	}
	if res.Status == broker.LoginTOTPRequired {
		// Challenge — в одноразовой cookie (не __Host-: значение и так
		// одноразовый случайный токен, страница 2FA на стендах без TLS).
		http.SetCookie(w, &http.Cookie{
			Name: totpChallengeCookieName, Value: res.TOTPChallenge,
			Path: "/login", HttpOnly: true, SameSite: http.SameSiteLaxMode,
			MaxAge: int(time.Duration(5 * time.Minute).Seconds()),
		})
		s.renderPage(w, http.StatusOK, "login2fa.html", pageData{Title: "Второй фактор"})
		return
	}
	setSessionCookie(w, res.SessionToken, res.SessionExpiry)
	redirectSeeOther(w, r, "/profile")
}

func (s *Server) loginFailed(w http.ResponseWriter, r *http.Request, requestID, email string) {
	slog.Warn("login failed", "email_present", email != "")
	data := pageData{
		Title:          "Вход",
		Flash:          "Неверный email или пароль.",
		FlashClass:     "error",
		OAuthProviders: s.cfg.cfg.OAuthProviders,
	}
	if requestID != "" {
		data.RequestID = requestID
		if p, err := s.cfg.cfg.Storage.PendingRequest(r.Context(), requestID); err == nil {
			data.ClientID = p.ClientID
			data.Scopes = strings.Join(p.Scopes, " ")
		}
	}
	// Generic: не раскрываем, что именно неверно.
	s.renderPage(w, http.StatusUnauthorized, "login.html", data)
}

// login2FA — завершение логина кодом второго фактора: прямого (challenge
// из cookie), внутри OIDC-флоу (request_id + challenge из формы) или
// федеративного (request_id + challenge из cookie, результат уже
// финализирован брокером — CompleteLoginWithResult).
func (s *Server) login2FA(w http.ResponseWriter, r *http.Request) {
	if !parsePost(w, r) {
		return
	}
	code := formString(r, "code", 16)
	requestID := formString(r, "request_id", 256)
	c, cookieErr := r.Cookie(totpChallengeCookieName)
	idKey := requestID
	if idKey == "" && cookieErr == nil {
		idKey = c.Value
	}
	if idKey != "" && !s.allowIdentity("2fa:"+idKey) {
		retryAfter(w)
		return
	}
	// Федеративный путь: challenge в cookie, результат уже у брокера.
	if requestID != "" && cookieErr == nil && c.Value != "" {
		res, err := s.cfg.cfg.Broker.CompleteTOTPLoginForRequest(r.Context(), c.Value, code, requestID)
		if err != nil {
			slog.Warn("federated totp failed")
			s.renderPage(w, http.StatusUnauthorized, "login2fa.html", pageData{
				Title: "Второй фактор", RequestID: requestID,
				Flash: "Код неверен или истёк.", FlashClass: "error",
			})
			return
		}
		clearCookie(w, totpChallengeCookieName, "/login")
		if err := s.cfg.cfg.Storage.CompleteLoginWithResult(r.Context(), requestID, res, []string{"otp"}); err != nil {
			s.completeResultError(w, err)
			return
		}
		setSessionCookie(w, res.SessionToken, res.SessionExpiry)
		s.authCallbackRedirect(w, r, requestID)
		return
	}
	if requestID != "" {
		challenge := formString(r, "challenge", 256)
		out, err := s.cfg.cfg.Storage.TOTPLogin(r.Context(), requestID, code)
		if err != nil || !out.Done {
			s.totpStepError(w, err, requestID, challenge)
			return
		}
		setSessionCookie(w, out.Result.SessionToken, out.Result.SessionExpiry)
		s.authCallbackRedirect(w, r, requestID)
		return
	}
	if cookieErr != nil || c.Value == "" {
		s.renderPage(w, http.StatusBadRequest, "login.html", pageData{
			Title: "Вход", Flash: "Сессия входа истекла. Начните заново.", FlashClass: "error",
		})
		return
	}
	res, err := s.cfg.cfg.Broker.CompleteTOTPLogin(r.Context(), c.Value, code)
	if err != nil {
		slog.Warn("totp failed")
		s.renderPage(w, http.StatusUnauthorized, "login2fa.html", pageData{
			Title: "Второй фактор", Flash: "Код неверен или истёк.", FlashClass: "error",
		})
		return
	}
	clearCookie(w, totpChallengeCookieName, "/login")
	setSessionCookie(w, res.SessionToken, res.SessionExpiry)
	redirectSeeOther(w, r, "/profile")
}

// totpChallengePage — шаг 2FA внутри OIDC-флоу (request_id + challenge).
func (s *Server) totpChallengePage(w http.ResponseWriter, requestID, challenge string) {
	s.renderPage(w, http.StatusOK, "login2fa.html", pageData{
		Title: "Второй фактор", RequestID: requestID, Challenge: challenge,
	})
}

// completeResultError — матрица HTTP-кодов завершения логина (см. секцию
// «Матрица ошибок завершения логина» в docs/ARCHITECTURE.md): pending-запрос
// не дожил до завершения (повтор callback, истёкший запрос, чужой/невалидный
// результат) — message-страницы 409/410/500 без редиректа на /profile.
func (s *Server) completeResultError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, oidc.ErrRequestDone):
		s.renderPage(w, http.StatusConflict, "message.html", pageData{
			Title: "Вход уже выполнен", Text: "Запрос авторизации уже завершён. Начните вход заново.",
		})
	case errors.Is(err, oidc.ErrRequestMismatch):
		// Generic: не раскрываем, результат чужого запроса или повтор.
		s.renderPage(w, http.StatusConflict, "message.html", pageData{
			Title: "Вход уже выполнен", Text: "Запрос авторизации уже завершён. Начните вход заново.",
		})
	case errors.Is(err, oidc.ErrRequestNotFound):
		s.renderPage(w, http.StatusGone, "message.html", pageData{
			Title: "Вход истёк", Text: "Запрос авторизации не найден или истёк. Начните вход заново.",
		})
	case errors.Is(err, oidc.ErrPasswordStepRequired):
		s.renderPage(w, http.StatusGone, "message.html", pageData{
			Title: "Вход истёк", Text: "Сессия входа истекла. Начните вход заново.",
		})
	case errors.Is(err, oidc.ErrInvalidLoginResult):
		// Внутренняя инвариантная ошибка: без деталей ни в ответ, ни в лог.
		slog.Warn("complete login: invalid login result")
		s.renderPage(w, http.StatusInternalServerError, "message.html", pageData{
			Title: "Ошибка входа", Text: "Не удалось завершить вход. Начните заново.",
		})
	default:
		slog.Warn("complete login with result failed", "err", err)
		s.renderPage(w, http.StatusInternalServerError, "message.html", pageData{
			Title: "Ошибка входа", Text: "Не удалось завершить вход. Начните заново.",
		})
	}
}

// totpStepError — матрица кодов для ошибок TOTP-шага внутри OIDC-флоу:
// неверный код (broker.ErrTOTPInvalid) — 401 challenge-страница (challenge
// жив, retry); остальное — матрица completeResultError (409/410/500).
func (s *Server) totpStepError(w http.ResponseWriter, err error, requestID, challenge string) {
	if err != nil && errors.Is(err, broker.ErrTOTPInvalid) {
		s.renderPage(w, http.StatusUnauthorized, "login2fa.html", pageData{
			Title: "Второй фактор", RequestID: requestID, Challenge: challenge,
			Flash: "Код неверен или истёк.", FlashClass: "error",
		})
		return
	}
	if err == nil {
		slog.Warn("oidc totp: login outcome not done")
	}
	s.completeResultError(w, err)
}

// authCallbackRedirect — браузер обратно в OP-callback zitadel.
func (s *Server) authCallbackRedirect(w http.ResponseWriter, r *http.Request, requestID string) {
	cb := s.cfg.cfg.Provider.AuthorizationEndpoint().Relative() + "/callback"
	http.Redirect(w, r, cb+"?id="+url.QueryEscape(requestID), http.StatusSeeOther)
}

// clearCookie удаляет cookie: path обязан совпадать с Path при set,
// иначе (RFC 6265) Set-Cookie с другим Path не удаляет старый cookie.
func clearCookie(w http.ResponseWriter, name, path string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: path, MaxAge: -1})
}

// --- register / confirm ----------------------------------------------------------

func (s *Server) registerPage(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, http.StatusOK, "register.html", pageData{Title: "Регистрация"})
}

func (s *Server) registerSubmit(w http.ResponseWriter, r *http.Request) {
	if !parsePost(w, r) {
		return
	}
	email := formString(r, "email", 254)
	password := formString(r, "password", 1024)
	password2 := formString(r, "password2", 1024)
	if !s.allowIdentity(email) {
		retryAfter(w)
		return
	}
	if password == "" || password != password2 {
		s.renderPage(w, http.StatusBadRequest, "register.html", pageData{
			Title: "Регистрация", Flash: "Пароли не совпадают.", FlashClass: "error",
		})
		return
	}
	if err := s.cfg.cfg.Broker.Register(r.Context(), email, password); err != nil {
		// Generic (stage-4 verifier: наружу generic-текст для дубля email):
		// не раскрываем существование аккаунта.
		slog.Warn("register failed")
		s.renderPage(w, http.StatusBadRequest, "register.html", pageData{
			Title: "Регистрация", Flash: "Регистрация не удалась: проверьте email и пароль.", FlashClass: "error",
		})
		return
	}
	s.renderPage(w, http.StatusOK, "message.html", pageData{
		Title: "Проверьте почту",
		Text:  "Если адрес корректен, письмо с подтверждением отправлено. Подтвердите email и войдите.",
		Next:  "/login",
	})
}

func (s *Server) confirmEmailPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !parsePost(w, r) {
			return
		}
	}
	token := formString(r, "token", maxTokenLen)
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
		if len(token) > maxTokenLen {
			token = token[:maxTokenLen]
		}
	}
	data := pageData{Title: "Подтверждение email"}
	if token == "" {
		data.Flash, data.FlashClass = "Токен подтверждения отсутствует.", "error"
	} else if err := s.cfg.cfg.Broker.ConfirmEmail(r.Context(), token); err != nil {
		slog.Warn("confirm email failed")
		data.Flash, data.FlashClass = "Токен недействителен или истёк.", "error"
	} else {
		data.Flash = "Email подтверждён. Теперь можно войти."
		data.Next = "/login"
	}
	s.renderPage(w, http.StatusOK, "message.html", data)
}

// --- password reset ----------------------------------------------------------------

func (s *Server) resetRequestPage(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, http.StatusOK, "reset_request.html", pageData{Title: "Восстановление пароля"})
}

func (s *Server) resetRequestSubmit(w http.ResponseWriter, r *http.Request) {
	if !parsePost(w, r) {
		return
	}
	email := formString(r, "email", 254)
	if !s.allowIdentity(email) {
		retryAfter(w)
		return
	}
	// Брокер всегда возвращает nil наружу (не раскрываем существование).
	if err := s.cfg.cfg.Broker.RequestPasswordReset(r.Context(), email); err != nil {
		slog.Error("password reset request failed", "err", err)
	}
	s.renderPage(w, http.StatusOK, "message.html", pageData{
		Title: "Восстановление пароля",
		Text:  "Если адрес существует, письмо со ссылкой сброса отправлено.",
		Next:  "/login",
	})
}

func (s *Server) resetConfirmPage(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	if token == "" {
		s.renderPage(w, http.StatusBadRequest, "message.html", pageData{
			Title: "Сброс пароля", Flash: "Ссылка недействительна.", FlashClass: "error",
		})
		return
	}
	s.renderPage(w, http.StatusOK, "reset_confirm.html", pageData{Title: "Новый пароль", Token: token})
}

func (s *Server) resetConfirmSubmit(w http.ResponseWriter, r *http.Request) {
	if !parsePost(w, r) {
		return
	}
	token := formString(r, "token", maxTokenLen)
	password := formString(r, "password", 1024)
	password2 := formString(r, "password2", 1024)
	if password == "" || password != password2 {
		s.renderPage(w, http.StatusBadRequest, "reset_confirm.html", pageData{
			Title: "Новый пароль", Token: token, Flash: "Пароли не совпадают.", FlashClass: "error",
		})
		return
	}
	if err := s.cfg.cfg.Broker.ResetPassword(r.Context(), token, password); err != nil {
		slog.Warn("reset password failed")
		s.renderPage(w, http.StatusBadRequest, "reset_confirm.html", pageData{
			Title: "Новый пароль", Token: token, Flash: "Ссылка недействительна или истекла.", FlashClass: "error",
		})
		return
	}
	s.renderPage(w, http.StatusOK, "message.html", pageData{
		Title: "Пароль изменён", Text: "Пароль обновлён, все сессии отозваны. Войдите заново.", Next: "/login",
	})
}

// --- profile ------------------------------------------------------------------------

func (s *Server) homeRedirect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.notFound(w, r)
		return
	}
	redirectSeeOther(w, r, "/profile")
}

func (s *Server) profilePage(w http.ResponseWriter, r *http.Request) {
	sc := sessionOf(r)
	user, err := s.cfg.cfg.Users.UserBySub(r.Context(), sc.Session.Sub)
	if err != nil {
		clearSessionCookie(w)
		redirectSeeOther(w, r, "/login")
		return
	}
	email := ""
	if user.EmailNormalized != nil {
		email = *user.EmailNormalized
	}
	noStore(w)
	s.renderPage(w, http.StatusOK, "profile.html", pageData{
		Title: "Профиль", Email: email, EmailVerified: user.EmailVerified, TotpEnabled: user.TotpEnabled,
	})
}

// changePasswordSubmit: свежая сессия и ротация — из LoginResult брокера.
func (s *Server) changePasswordSubmit(w http.ResponseWriter, r *http.Request) {
	if !parsePost(w, r) {
		return
	}
	sc := sessionOf(r)
	current := formString(r, "current", 1024)
	newPassword := formString(r, "new", 1024)
	res, err := s.cfg.cfg.Broker.ChangePassword(r.Context(), sc.Session.Sub, current, newPassword)
	if err != nil {
		slog.Warn("change password failed")
		s.renderPage(w, http.StatusBadRequest, "message.html", pageData{
			Title: "Смена пароля", Flash: "Не удалось сменить пароль: проверьте текущий пароль.", FlashClass: "error",
			Next: "/profile",
		})
		return
	}
	// Все старые сессии отозваны; ставим свежую (ротация по логину).
	clearSessionCookie(w)
	setSessionCookie(w, res.SessionToken, res.SessionExpiry)
	s.renderPage(w, http.StatusOK, "message.html", pageData{
		Title: "Пароль изменён", Text: "Пароль обновлён, прочие сессии отозваны.",
	})
}

// --- TOTP ---------------------------------------------------------------------------

// totpSetupPage: одноразовый показ секрета и otpauth-URI (no-store).
// QR-код: BLOCKED по критериям выбора библиотеки (см. отчёт ## task-6),
// fallback — текстовые секрет и URI (карточка этапа 6).
func (s *Server) totpSetupPage(w http.ResponseWriter, r *http.Request) {
	sc := sessionOf(r)
	enroll, err := s.cfg.cfg.Broker.BeginTOTPEnrollment(r.Context(), sc.Session.Sub)
	if err != nil {
		s.renderPage(w, http.StatusConflict, "message.html", pageData{
			Title: "TOTP", Flash: "Не удалось начать настройку: возможно, 2FA уже включена.", FlashClass: "error",
			Next: "/profile",
		})
		return
	}
	noStore(w)
	s.renderPage(w, http.StatusOK, "totp_setup.html", pageData{
		Title: "Настройка TOTP", Secret: enroll.Secret, OTPAuthURL: enroll.OTPAuthURL,
	})
}

// totpConfirmSubmit активирует 2FA; резервные коды показываются один раз.
func (s *Server) totpConfirmSubmit(w http.ResponseWriter, r *http.Request) {
	if !parsePost(w, r) {
		return
	}
	sc := sessionOf(r)
	code := formString(r, "code", 16)
	codes, err := s.cfg.cfg.Broker.ConfirmTOTPEnrollment(r.Context(), sc.Session.Sub, code)
	if err != nil {
		slog.Warn("totp confirm failed")
		s.renderPage(w, http.StatusBadRequest, "message.html", pageData{
			Title: "TOTP", Flash: "Код неверен: повторите настройку.", FlashClass: "error",
			Next: "/profile/totp/setup",
		})
		return
	}
	noStore(w)
	s.renderPage(w, http.StatusOK, "totp_confirm.html", pageData{
		Title: "2FA включена", BackupCodes: codes,
	})
}

// --- logout / oauth -------------------------------------------------------------------

func (s *Server) logoutSubmit(w http.ResponseWriter, r *http.Request) {
	sc := sessionOf(r)
	s.revokeSession(r.Context(), store.HashToken(sc.Token))
	clearSessionCookie(w)
	redirectSeeOther(w, r, "/login")
}

// oauthBegin стартует федеративный вход: state-cookie ставит брокер.
// request_id (OIDC-флоу) валидируется до старта upstream и пробрасывается
// в state-cookie (вернётся в LoginResult.OIDCRequestID).
func (s *Server) oauthBegin(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("provider")
	requestID := r.URL.Query().Get("request_id")
	if requestID != "" {
		if _, err := s.cfg.cfg.Storage.PendingRequest(r.Context(), requestID); err != nil {
			s.renderPage(w, http.StatusGone, "message.html", pageData{
				Title: "Вход истёк", Text: "Запрос авторизации не найден или истёк. Начните вход заново.",
			})
			return
		}
	}
	var authURL, cookieValue string
	var err error
	if requestID != "" {
		authURL, cookieValue, err = s.cfg.cfg.Broker.BeginOAuthFlowForRequest(r.Context(), providerID, requestID)
	} else {
		authURL, cookieValue, err = s.cfg.cfg.Broker.BeginOAuthFlow(r.Context(), providerID)
	}
	if err != nil {
		slog.Warn("oauth begin failed", "provider", providerID)
		s.renderPage(w, http.StatusBadRequest, "message.html", pageData{
			Title: "Вход через провайдера", Flash: "Провайдер недоступен.", FlashClass: "error",
			Next: "/login",
		})
		return
	}
	http.SetCookie(w, broker.NewOAuthStateCookie(cookieValue, s.stateCookieTTL()))
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

func (s *Server) stateCookieTTL() time.Duration {
	// Единый источник TTL — broker.Config.StateCookieTTL, прокинутый через
	// web.Config; константа — только fallback для нулевого значения.
	if ttl := s.cfg.cfg.StateCookieTTL; ttl > 0 {
		return ttl
	}
	return defaultStateCookieTTL
}

// oauthCallback завершает федеративный вход (строгая линковка — брокер).
func (s *Server) oauthCallback(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("provider")
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	stateCookie := broker.OAuthStateCookieFromRequest(r)
	res, err := s.cfg.cfg.Broker.HandleOAuthCallback(r.Context(), providerID, code, state, stateCookie)
	if err != nil {
		slog.Warn("oauth callback failed", "provider", providerID)
		s.renderPage(w, http.StatusForbidden, "message.html", pageData{
			Title: "Вход через провайдера",
			Flash: "Вход через провайдера не выполнен. Начните заново.", FlashClass: "error",
			Next: "/login",
		})
		return
	}
	if res.Status == broker.LoginTOTPRequired {
		http.SetCookie(w, &http.Cookie{
			Name: totpChallengeCookieName, Value: res.TOTPChallenge,
			Path: "/login", HttpOnly: true, SameSite: http.SameSiteLaxMode,
			MaxAge: int(time.Duration(5 * time.Minute).Seconds()),
		})
		if res.OIDCRequestID != "" {
			// Федеративный путь внутри OIDC-флоу: форма тащит request_id.
			s.totpChallengePage(w, res.OIDCRequestID, res.TOTPChallenge)
			return
		}
		s.renderPage(w, http.StatusOK, "login2fa.html", pageData{Title: "Второй фактор"})
		return
	}
	if res.OIDCRequestID != "" {
		// Запрос уже финализирован брокером: завершаем pending и
		// возвращаем браузер в OP-callback (не на /profile).
		if err := s.cfg.cfg.Storage.CompleteLoginWithResult(r.Context(), res.OIDCRequestID, res, nil); err != nil {
			s.completeResultError(w, err)
			return
		}
		setSessionCookie(w, res.SessionToken, res.SessionExpiry)
		s.authCallbackRedirect(w, r, res.OIDCRequestID)
		return
	}
	setSessionCookie(w, res.SessionToken, res.SessionExpiry)
	redirectSeeOther(w, r, "/profile")
}
