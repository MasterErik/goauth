// Cookie-сессии web: __Host-cookie с сырым токеном брокера (в БД — хэш),
// idle-таймаут 12ч по last_seen_at с touch, ротация = новая сессия при
// каждом логине/2FA (broker.FinalizeLogin создаёт новую строку).
package web

import (
	"context"
	"net/http"
	"time"

	"github.com/mastererik/goauth/store"
)

type sessionKey struct{}

// sessionContext — данные аутентифицированной сессии запроса.
type sessionContext struct {
	Session store.Session
	Token   string // сырое значение cookie
}

// newSessionCookie — __Host- атрибуты: Secure, HttpOnly, SameSite=Lax,
// Path=/, без Domain (браузерные требования к __Host- префиксу).
func newSessionCookie(value string, expires time.Time) *http.Cookie {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	}
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// sessionFromRequest извлекает и проверяет cookie-сессию:
//   - строка БД обязана существовать и быть неистёкшей (absolute 24ч);
//   - idle: now - last_seen_at > idleTTL => сессия отзывается (если
//     доступен SessionToucher), cookie очищается;
//   - живая сессия с «протухшим» touch-порогом обновляет last_seen_at.
func (s *Server) sessionFromRequest(r *http.Request) (*sessionContext, bool) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return nil, false
	}
	hash := store.HashToken(c.Value)
	sess, err := s.cfg.cfg.Sessions.SessionByTokenHash(r.Context(), hash)
	if err != nil {
		return nil, false
	}
	now := s.cfg.now()
	if !now.Before(sess.ExpiresAt) {
		s.revokeSession(r.Context(), hash)
		return nil, false
	}
	if now.Sub(sess.LastSeenAt) > s.cfg.sessionIdleTTL {
		// Idle 12ч истёк: отзыв одной сессии (не всех пользовательских).
		s.revokeSession(r.Context(), hash)
		return nil, false
	}
	if now.Sub(sess.LastSeenAt) > s.cfg.touchThreshold {
		if t := s.cfg.cfg.SessionToucher; t != nil {
			// best-effort: неудача touch не блокирует запрос.
			_ = t.TouchSessionLastSeen(r.Context(), hash, now)
		}
	}
	return &sessionContext{Session: sess, Token: c.Value}, true
}

func (s *Server) revokeSession(ctx context.Context, hash []byte) {
	if t := s.cfg.cfg.SessionToucher; t != nil {
		// best-effort: cookie всё равно очищается, ошибка отзыва не должна ломать logout/редирект.
		_ = t.RevokeSessionByTokenHash(ctx, hash)
	}
}

// requireSession пропускает запрос дальше только с живой сессией,
// иначе — редирект на /login (без параметров).
func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sc, ok := s.sessionFromRequest(r)
		if !ok {
			clearSessionCookie(w)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), sessionKey{}, sc)
		next(w, r.WithContext(ctx))
	}
}

func sessionOf(r *http.Request) *sessionContext {
	sc, _ := r.Context().Value(sessionKey{}).(*sessionContext)
	return sc
}

// setSessionCookie ставит свежую сессию после логина/ротации.
func setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, newSessionCookie(token, expires))
}
