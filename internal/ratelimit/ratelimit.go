// Package ratelimit — внутренние ограничители частоты запросов:
// реестр лимитеров по ключу (IP / аккаунт / email / client_id) поверх
// golang.org/x/time/rate без фоновых горутин и тикеров: вытеснение —
// только восстановившиеся (полные) лимитеры, чистка — ленивая на Allow.
// Не публикуется наружу; используется пакетом web.
package ratelimit

import (
	"net"
	"net/http"
	"net/netip"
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

// TrustedProxies — предразобранный набор доверенных IP-адресов и
// CIDR-префиксов для извлечения клиентского IP из X-Forwarded-For без
// net.ParseCIDR на каждый входящий HTTP-запрос.
type TrustedProxies struct {
	addrs    map[netip.Addr]struct{}
	prefixes []netip.Prefix
}

// NewTrustedProxies один раз разбирает карту доверенных IP/CIDR
// (значения false и невалидные записи пропускаются).
func NewTrustedProxies(raw map[string]bool) *TrustedProxies {
	tp := &TrustedProxies{}
	if len(raw) == 0 {
		return tp
	}
	for entry, enabled := range raw {
		if !enabled {
			continue
		}
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				continue
			}
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			tp.prefixes = append(tp.prefixes, p.Masked())
			continue
		}
		ip, ok := parseAddr(s)
		if !ok {
			continue
		}
		if tp.addrs == nil {
			tp.addrs = make(map[netip.Addr]struct{})
		}
		tp.addrs[ip] = struct{}{}
	}
	return tp
}

func (tp *TrustedProxies) isEmpty() bool {
	return tp == nil || (len(tp.addrs) == 0 && len(tp.prefixes) == 0)
}

// Contains сообщает, входит ли ip в предразобранный список доверенных
// адресов или CIDR-префиксов.
func (tp *TrustedProxies) Contains(ip netip.Addr) bool {
	if tp.isEmpty() || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if _, ok := tp.addrs[ip]; ok {
		return true
	}
	for _, p := range tp.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP — IP клиента с учётом предразобранных доверенных прокси:
// X-Forwarded-For учитывается только если удалённый адрес — доверенный прокси;
// иначе — RemoteAddr. При наличии X-Forwarded-For цепочка просматривается
// справа налево: выбирается крайний правый валидный IP, не входящий в tp
// (безопасно при append-прокси; если все хопы доверенные — берётся крайний
// левый валидный IP или RemoteAddr). IPv6 агрегируется до /64 (anti-rotation по /128).
func (tp *TrustedProxies) ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, ok := parseAddr(host)
	if !ok {
		return host
	}
	if !tp.isEmpty() && tp.Contains(ip) {
		if values := r.Header.Values("X-Forwarded-For"); len(values) > 0 {
			var leftmostValid netip.Addr
			var hasLeftmost bool
			var untrusted netip.Addr
			var hasUntrusted bool
			for vi := len(values) - 1; vi >= 0 && !hasUntrusted; vi-- {
				v := values[vi]
				for v != "" {
					var part string
					if idx := strings.LastIndexByte(v, ','); idx >= 0 {
						part = v[idx+1:]
						v = v[:idx]
					} else {
						part = v
						v = ""
					}
					cip, ok := parseAddr(part)
					if !ok {
						continue
					}
					leftmostValid = cip
					hasLeftmost = true
					if !tp.Contains(cip) {
						untrusted = cip
						hasUntrusted = true
						break
					}
				}
			}
			if hasUntrusted {
				ip = untrusted
			} else if hasLeftmost {
				ip = leftmostValid
			}
		}
	}
	if ip.Is6() {
		// IPv6: ключ — /64 префикс.
		if p, err := ip.Prefix(64); err == nil {
			return p.Addr().String()
		}
	}
	return ip.String()
}

func parseAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// ClientIP — обратно-совместимая обёртка над TrustedProxies.ClientIP.
// Для горячих путей используйте NewTrustedProxies(...).ClientIP(r).
func ClientIP(r *http.Request, trustedProxies map[string]bool) string {
	return NewTrustedProxies(trustedProxies).ClientIP(r)
}

// Key нормализует произвольный идентификатор аккаунта/email в ключ
// лимитера (lower-case, trim): перебор вариаций регистра не должен
// обходить per-identity лимит.
func Key(identity string) string {
	return strings.ToLower(strings.TrimSpace(identity))
}
