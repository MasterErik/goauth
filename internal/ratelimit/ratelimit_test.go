// Тесты ratelimit: вытеснение только восстановленных лимитеров, IPv6 /64,
// доверенные прокси, нормализация ключей. Без фоновых горутин.
package ratelimit

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestRegistryAllowBurst(t *testing.T) {
	// 300/мин = 5/с, burst 3.
	g := NewRegistry(300, 3)
	allowed := 0
	for i := 0; i < 5; i++ {
		if g.Allow("ip-1") {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("allowed = %d, want 3 (burst)", allowed)
	}
	// другой ключ — своё ведро.
	if !g.Allow("ip-2") {
		t.Fatalf("independent key limited")
	}
}

func TestRegistryEvictsRecoveredOnly(t *testing.T) {
	// 600/мин = 10/с, burst 1: восстановление ведра ~100мс.
	g := NewRegistry(600, 1)
	if !g.Allow("k") {
		t.Fatalf("first allow")
	}
	// k остывает до полного ведра.
	time.Sleep(150 * time.Millisecond)
	// exhausted расходует своё ведро сейчас и не успеет восстановиться.
	if !g.Allow("exhausted") {
		t.Fatalf("exhausted first allow")
	}
	if g.Allow("exhausted") {
		t.Fatalf("burst 1 exhausted")
	}
	// Прогоняем достаточное число вызовов, чтобы сработала ленивая чистка.
	for i := 0; i < evictionCheckEvery; i++ {
		g.Allow(fmt.Sprintf("noise-%d", i))
	}
	// Восстановленный k вытеснен; исчерпанный exhausted — нет:
	// его лимит всё ещё действует.
	if g.Allow("exhausted") {
		t.Fatalf("exhausted key evicted or recovered too early")
	}
}

func TestClientIPTrustedProxyAndIPv6(t *testing.T) {
	trusted := map[string]bool{"10.0.0.1": true, "10.0.0.2": true}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.1:44321"
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 10.0.0.2")
	if got := ClientIP(req, trusted); got != "203.0.113.7" {
		t.Fatalf("trusted proxy: got %q, want 203.0.113.7", got)
	}
	// недоверенный «прокси»: XFF игнорируется.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "192.0.2.9:5555"
	req2.Header.Set("X-Forwarded-For", "6.6.6.6")
	if got := ClientIP(req2, trusted); got != "192.0.2.9" {
		t.Fatalf("untrusted proxy: got %q", got)
	}
	// IPv6 агрегируется в /64.
	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	req3.RemoteAddr = "[2001:db8:1:2:3:4:5:6]:9999"
	want := "2001:db8:1:2::"
	if got := ClientIP(req3, nil); got != want {
		t.Fatalf("ipv6: got %q, want %q", got, want)
	}
	// /64 повороты адреса — один ключ.
	req4 := httptest.NewRequest(http.MethodGet, "/", nil)
	req4.RemoteAddr = "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:9999"
	if ClientIP(req4, nil) != want {
		t.Fatalf("ipv6 /64 rotation bypassed")
	}
}

func TestKeyNormalization(t *testing.T) {
	if Key("  User@Example.COM ") != "user@example.com" {
		t.Fatalf("Key = %q", Key("  User@Example.COM "))
	}
}

func TestNewRegistryClampsNonPositiveRate(t *testing.T) {
	cases := []struct {
		name string
		epm  float64
	}{
		{"zero", 0},
		{"negative", -60},
		{"nan", math.NaN()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := NewRegistry(tc.epm, 2)
			if g.limit <= 0 {
				t.Fatalf("limit = %v, want > 0", g.limit)
			}
			if !g.Allow("k") || !g.Allow("k") {
				t.Fatalf("expected burst of 2 to be allowed")
			}
			if g.Allow("k") {
				t.Fatalf("expected 3rd call to be rate limited")
			}
		})
	}
}

func TestRegistryMapSizeCapUnderFlood(t *testing.T) {
	g := NewRegistry(60, 1)
	total := maxLimiters + 500
	for i := 0; i < total; i++ {
		g.Allow(fmt.Sprintf("flood-%d", i))
		if n := g.Len(); n > maxLimiters {
			t.Fatalf("Len() = %d exceeded maxLimiters=%d at i=%d", n, maxLimiters, i)
		}
	}
	if n := g.Len(); n > maxLimiters {
		t.Fatalf("final Len() = %d > maxLimiters=%d", n, maxLimiters)
	}
}

func TestRegistryConcurrentFloodRace(t *testing.T) {
	g := NewRegistry(60, 1)
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 3000; i++ {
				g.Allow(fmt.Sprintf("w%d-k%d", id, i))
			}
		}(w)
	}
	wg.Wait()
	if n := g.Len(); n > maxLimiters {
		t.Fatalf("Len() = %d > maxLimiters=%d", n, maxLimiters)
	}
}

func TestClientIPXFFRightmostUntrusted(t *testing.T) {
	trusted := map[string]bool{"10.0.0.1": true, "10.0.0.2": true}
	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		trusted    map[string]bool
		want       string
	}{
		{
			name:       "spoofed leftmost ignored with append proxy",
			remoteAddr: "10.0.0.1:1234",
			xff:        "198.51.100.99, 203.0.113.7, 10.0.0.2",
			trusted:    trusted,
			want:       "203.0.113.7",
		},
		{
			name:       "stops at rightmost untrusted hop",
			remoteAddr: "10.0.0.1:1234",
			xff:        "203.0.113.7, 198.51.100.5",
			trusted:    map[string]bool{"10.0.0.1": true},
			want:       "198.51.100.5",
		},
		{
			name:       "all hops trusted falls back to leftmost valid",
			remoteAddr: "10.0.0.1:1234",
			xff:        "10.0.0.2, 10.0.0.1",
			trusted:    trusted,
			want:       "10.0.0.2",
		},
		{
			name:       "skips invalid hops",
			remoteAddr: "10.0.0.1:1234",
			xff:        "bad, 203.0.113.7, garbage, 10.0.0.2",
			trusted:    trusted,
			want:       "203.0.113.7",
		},
		{
			name:       "all invalid hops falls back to RemoteAddr",
			remoteAddr: "10.0.0.1:1234",
			xff:        "bad, garbage",
			trusted:    trusted,
			want:       "10.0.0.1",
		},
		{
			name:       "ipv6 rightmost untrusted masked to /64",
			remoteAddr: "10.0.0.1:1234",
			xff:        "198.51.100.1, 2001:db8:1:2:3:4:5:6, 10.0.0.2",
			trusted:    trusted,
			want:       "2001:db8:1:2::",
		},
		{
			name:       "cidr trusted proxy",
			remoteAddr: "10.1.2.3:1234",
			xff:        "198.51.100.1, 203.0.113.8, 10.9.8.7",
			trusted:    map[string]bool{"10.0.0.0/8": true},
			want:       "203.0.113.8",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := ClientIP(req, tc.trusted); got != tc.want {
				t.Fatalf("ClientIP() = %q, want %q", got, tc.want)
			}
			tp := NewTrustedProxies(tc.trusted)
			if got := tp.ClientIP(req); got != tc.want {
				t.Fatalf("TrustedProxies.ClientIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTrustedProxiesPreparsedContains(t *testing.T) {
	tp := NewTrustedProxies(map[string]bool{
		"10.0.0.1":         true,
		"10.1.0.0/16":      true,
		"10.0.0.2":         false, // отключённая запись не доверяется
		"2001:0db8::0001":  true,  // неканонический IPv6
		"fd00:1234::/32":   true,
		"::ffff:192.0.2.5": true, // IPv4-mapped IPv6
		"not-an-ip":        true,
		"10.0.0.1/99":      true,
		"":                 true,
	})

	cases := []struct {
		name string
		ip   string
		want bool
	}{
		{"ipv4 exact hit", "10.0.0.1", true},
		{"ipv4 disabled entry", "10.0.0.2", false},
		{"ipv4 cidr hit", "10.1.42.7", true},
		{"ipv4 cidr miss", "10.2.0.1", false},
		{"ipv4-mapped ipv6 matches ipv4 exact", "::ffff:10.0.0.1", true},
		{"ipv4-mapped ipv6 matches ipv4 cidr", "::ffff:10.1.9.9", true},
		{"ipv4 matches ipv4-mapped entry", "192.0.2.5", true},
		{"ipv6 canonical hit", "2001:db8::1", true},
		{"ipv6 miss", "2001:db8::2", false},
		{"ipv6 cidr hit", "fd00:1234:abcd::9", true},
		{"ipv6 cidr miss", "fd00:5678::1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			if got := tp.Contains(addr); got != tc.want {
				t.Fatalf("Contains(%q) = %v, want %v", tc.ip, got, tc.want)
			}
		})
	}

	if tp.Contains(netip.Addr{}) {
		t.Fatalf("Contains(invalid Addr) = true, want false")
	}

	var nilTP *TrustedProxies
	if nilTP.Contains(netip.MustParseAddr("10.0.0.1")) {
		t.Fatalf("nil TrustedProxies.Contains = true, want false")
	}
	emptyTP := NewTrustedProxies(nil)
	if emptyTP.Contains(netip.MustParseAddr("10.0.0.1")) {
		t.Fatalf("empty TrustedProxies.Contains = true, want false")
	}
}

func TestTrustedProxiesClientIPEdgeCases(t *testing.T) {
	t.Run("ipv6 cidr trusted proxy and ipv6 client /64", func(t *testing.T) {
		tp := NewTrustedProxies(map[string]bool{"fd00::/64": true})
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "[fd00::42]:443"
		req.Header.Add("X-Forwarded-For", "198.51.100.1, 2001:db8:aa:bb:11:22:33:44")
		req.Header.Add("X-Forwarded-For", "fd00::99")
		if got := tp.ClientIP(req); got != "2001:db8:aa:bb::" {
			t.Fatalf("ClientIP() = %q, want 2001:db8:aa:bb::", got)
		}
	})

	t.Run("ipv4-mapped ipv6 remote addr matches ipv4 cidr proxy", func(t *testing.T) {
		tp := NewTrustedProxies(map[string]bool{"10.0.0.0/8": true})
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "[::ffff:10.5.6.7]:12345"
		req.Header.Set("X-Forwarded-For", "203.0.113.55")
		if got := tp.ClientIP(req); got != "203.0.113.55" {
			t.Fatalf("ClientIP() = %q, want 203.0.113.55", got)
		}
	})

	t.Run("nil receiver ignores XFF safely", func(t *testing.T) {
		var nilTP *TrustedProxies
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "192.0.2.10:8080"
		req.Header.Set("X-Forwarded-For", "203.0.113.1")
		if got := nilTP.ClientIP(req); got != "192.0.2.10" {
			t.Fatalf("nil TrustedProxies.ClientIP() = %q, want 192.0.2.10", got)
		}
	})
}
