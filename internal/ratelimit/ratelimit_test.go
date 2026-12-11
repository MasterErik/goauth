// Тесты ratelimit: вытеснение только восстановленных лимитеров, IPv6 /64,
// доверенные прокси, нормализация ключей. Без фоновых горутин.
package ratelimit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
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
	trusted := map[string]bool{"10.0.0.1": true}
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
