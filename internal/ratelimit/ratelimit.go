// Package ratelimit — внутренние ограничители частоты запросов:
// реестр лимитеров по ключу (IP / аккаунт / email / client_id) поверх
// golang.org/x/time/rate без фоновых горутин и тикеров: вытеснение —
// только восстановившиеся (полные) лимитеры, чистка — ленивая на Allow.
// Не публикуется наружу; используется пакетом web.
package ratelimit

import (
	"net"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/time/rate"
)

// Registry — реестр независимых лимитеров по строковому ключу.
// Нулевое значение не готово: используйте NewRegistry.
type Registry struct {
	mu    sync.Mutex
	ltrs  map[string]*rate.Limiter
	limit rate.Limit
	burst int
	calls int // ленивый счётчик для периодического вытеснения
}

// NewRegistry создаёт реестр: eventsPerMinute — средняя частота (событий/мин,
// неположительные значения ограничиваются снизу 1), burst — размер ведра.
func NewRegistry(eventsPerMinute float64, burst int) *Registry {
	if !(eventsPerMinute > 0) {
		eventsPerMinute = 1
	}
	if burst <= 0 {
		burst = 1
	}
	return &Registry{
		ltrs:  make(map[string]*rate.Limiter),
		limit: rate.Limit(eventsPerMinute / 60.0),
		burst: burst,
	}
}

// Allow резервирует одно событие для ключа; false — лимит исчерпан.
func (g *Registry) Allow(key string) bool {
	g.mu.Lock()
	l, ok := g.ltrs[key]
	if !ok {
		if len(g.ltrs) >= maxLimiters {
			g.evictRecoveredLocked()
			if len(g.ltrs) >= maxLimiters {
				for k := range g.ltrs {
					delete(g.ltrs, k)
					if len(g.ltrs) < maxLimiters {
						break
					}
				}
			}
		}
		l = rate.NewLimiter(g.limit, g.burst)
		g.ltrs[key] = l
	}
	g.calls++
	if g.calls >= evictionCheckEvery {
		g.calls = 0
		g.evictRecoveredLocked()
	}
	g.mu.Unlock()
	return l.Allow()
}

const (
	// evictionCheckEvery — как часто Allow ищет восстановившиеся лимитеры
	// (полное ведро = токены вернулись к burst — ключ давно не активен).
	evictionCheckEvery = 64

	// maxLimiters — верхний предел числа ключей в реестре для защиты от OOM
	// при флуде уникальными ключами.
	maxLimiters = 10000
)

// evictRecoveredLocked удаляет записи, чьи ведра полны: «вытеснение
// только восстановленных лимитеров» — активные и исчерпанные ключи
// не трогаем. g.mu взят.
func (g *Registry) evictRecoveredLocked() {
	for k, l := range g.ltrs {
		// Tokens() не резервирует; burst лимитеров достигается только
		// после периода простоя >= burst/limit.
		if l.Tokens() >= float64(g.burst) {
			delete(g.ltrs, k)
		}
	}
}

// Len — число активных ключей (диагностика/тесты).
func (g *Registry) Len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.ltrs)
}

// ClientIP — IP клиента с учётом доверенных прокси: X-Forwarded-For
// учитывается только если удалённый адрес — доверенный прокси; иначе —
// RemoteAddr. При наличии X-Forwarded-For цепочка просматривается справа налево:
// выбирается крайний правый валидный IP, не входящий в trustedProxies
// (безопасно при append-прокси; если все хопы доверенные — берётся крайний
// левый валидный IP или RemoteAddr). IPv6 агрегируется до /64 (anti-rotation по /128).
func ClientIP(r *http.Request, trustedProxies map[string]bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return host
	}
	if len(trustedProxies) > 0 && trustedProxy(ip, trustedProxies) {
		if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
			fwd := strings.Join(values, ",")
			parts := strings.Split(fwd, ",")
			var leftmostValid net.IP
			var untrusted net.IP
			for i := len(parts) - 1; i >= 0; i-- {
				p := strings.TrimSpace(parts[i])
				if p == "" {
					continue
				}
				cip := net.ParseIP(p)
				if cip == nil {
					continue
				}
				leftmostValid = cip
				if !trustedProxy(cip, trustedProxies) {
					untrusted = cip
					break
				}
			}
			if untrusted != nil {
				ip = untrusted
			} else if leftmostValid != nil {
				ip = leftmostValid
			}
		}
	}
	if ip.To4() == nil && ip.To16() != nil {
		// IPv6: ключ — /64 префикс.
		b := ip.To16()
		mask := net.CIDRMask(64, 128)
		network := b.Mask(mask)
		return network.String()
	}
	return ip.String()
}

func trustedProxy(ip net.IP, trusted map[string]bool) bool {
	if trusted[ip.String()] {
		return true
	}
	for cidr := range trusted {
		if strings.Contains(cidr, "/") {
			if _, network, err := net.ParseCIDR(cidr); err == nil && network.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// Key нормализует произвольный идентификатор аккаунта/email в ключ
// лимитера (lower-case, trim): перебор вариаций регистра не должен
// обходить per-identity лимит.
func Key(identity string) string {
	return strings.ToLower(strings.TrimSpace(identity))
}
