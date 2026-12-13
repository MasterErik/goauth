// Unit: clearCookie должен удалять cookie с тем же Path, что был при set
// (RFC 6265: path — часть ключа cookie).
package web

import (
	"net/http/httptest"
	"testing"
)

func TestClearCookieMatchingPath(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{name: "totp challenge", path: "/login"},
		{name: "session", path: "/"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			clearCookie(rec, totpChallengeCookieName, tc.path)
			resp := rec.Result()
			defer func() { _ = resp.Body.Close() }()
			cookies := resp.Cookies()
			if len(cookies) != 1 {
				t.Fatalf("cookies = %d, want 1", len(cookies))
			}
			c := cookies[0]
			if c.Name != totpChallengeCookieName {
				t.Fatalf("name = %q", c.Name)
			}
			if c.Path != tc.path {
				t.Fatalf("path = %q, want %q", c.Path, tc.path)
			}
			if c.MaxAge >= 0 {
				t.Fatalf("maxAge = %d, want < 0", c.MaxAge)
			}
			if c.Value != "" {
				t.Fatalf("value = %q, want empty", c.Value)
			}
		})
	}
}
