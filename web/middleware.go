// Middleware: security headers (CSP без inline, frame-ancestors 'none',
// Referrer-Policy no-referrer), origin-проверка POST (cross-origin
// protection), rate limiting (IP+identity для login-путей; /token по
// client_id), no-store.
package web

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/mastererik/goauth/internal/ratelimit"
)

// securityHeadersMiddleware применяет заголовки ко всем ответам web.
type securityHeadersMiddleware struct {
	next http.Handler
}

const contentSecurityPolicy = "default-src 'none'; style-src 'self'; img-src 'self'; " +
	"form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

func (m securityHeadersMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	m.next.ServeHTTP(w, r)
}

// securityHeaders оборачивает handler (и Page-нот-фаунд как дефолт).
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	h := http.Handler(securityHeadersMiddleware{next: next})
	return s.crossOriginProtection(h)
}

// crossOriginProtection отклоняет POST из чужого Origin (CSRF):
// Origin обязан отсутствовать (same-origin браузеры посылают его на
// cross-origin POST; curl/серверные клиенты — нет) или совпадать по
// хосту с BaseURL. Cookies SameSite=Lax — второй рубеж.
func (s *Server) crossOriginProtection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			origin := r.Header.Get("Origin")
			if origin != "" && !s.sameOrigin(origin, r.Host) {
				http.Error(w, "cross-origin request rejected", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) sameOrigin(origin, host string) bool {
	u, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(origin), "/"))
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	if base, err := url.Parse(s.cfg.cfg.BaseURL); err == nil && base.Scheme != "" && base.Host != "" {
		return strings.EqualFold(u.Scheme, base.Scheme) && strings.EqualFold(u.Host, base.Host)
	}
	return host != "" && strings.EqualFold(u.Host, host)
}

// rateLimitLogin: лимит по IP (5/мин) до хендлера; лимит по identity
// (email из формы) проверяется в хендлере через allowIdentity.
func (s *Server) rateLimitLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := ratelimit.ClientIP(r, s.cfg.cfg.TrustedProxies)
		if !s.perIP.Allow("ip:" + ip) {
			retryAfter(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allowIdentity — per-аккаунт/email лимит (5/мин); вызывается хендлером
// после парсинга формы, до обращения к брокеру.
func (s *Server) allowIdentity(identity string) bool {
	key := ratelimit.Key(identity)
	if key == "" {
		return true // нет identity — остаётся IP-лимит
	}
	return s.perIdentity.Allow("id:" + key)
}

// opEndpoints оборачивает zitadel OP-handler: Cache-Control: no-store
// на всех ответах /token (RFC 6749 §5.1 — токены в ответе), MaxBytesReader
// с 413 на oversized body и rate limiting по client_id (высокая квота,
// не по IP — машины, не люди). Защита безусловна для любого POST /token,
// независимо от Content-Type: ParseForm вызывается всегда (для не-form CT
// он парсит только query, тело не читается) — client_id из query тоже
// лимитируется, а MaxBytesReader навешивается до передачи в OP-хендлер.
func (s *Server) opEndpoints(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isToken := strings.HasSuffix(r.URL.Path, "/token")
		if isToken {
			noStore(w)
		}
		if isToken && r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
			// Быстрый путь: известный oversized Content-Length — 413 сразу
			// (для не-form CT ParseForm тело не читает, ошибка придёт поздно).
			if r.ContentLength > maxBodyBytes {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			// ParseForm кэширует результат: OP-хендлер прочитает ту же форму.
			// Для не-form CT парсится только query — тело не читается.
			if err := r.ParseForm(); err != nil {
				if isMaxBytesError(err) {
					http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
					return
				}
				// Прочие ошибки парсинга — на усмотрение OP-хендлера
				// (invalid_request), как раньше.
			} else {
				// Пустой/отсутствующий client_id не должен открывать
				// нелимитированный путь: общий fallback-бакет на IP,
				// валидный client_id — свой собственный бакет.
				key := r.Form.Get("client_id")
				if key == "" {
					key = "client:unknown|" + ratelimit.ClientIP(r, s.cfg.cfg.TrustedProxies)
				} else {
					key = "client:" + key
				}
				if !s.perClientToken.Allow(key) {
					retryAfter(w)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func retryAfter(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	http.Error(w, "too many requests", http.StatusTooManyRequests)
}

// noStore помечает ответ Cache-Control: no-store (токены, секреты TOTP).
func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}
