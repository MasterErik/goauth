// Тесты TTL OAuth state-cookie: web.Config.StateCookieTTL — единый источник
// (прокидывается из broker.Config в cmd/server), 0 => дефолт 10 минут.
package web

import (
	"net/http"
	"testing"
	"time"

	"github.com/mastererik/goauth/broker"
)

// newOAuthEnv — окружение с одним fake OAuth-провайдером (кнопка /begin).
func newOAuthEnv(t *testing.T, webExtra func(*Config)) *webEnv {
	t.Helper()
	return newWebEnvWebOpt(t, func(cfg *broker.Config) {
		cfg.Providers = map[string]broker.OAuthProvider{
			"testprov": {
				ClientID:    "upstream-client",
				AuthURL:     "https://upstream.example/auth",
				TokenURL:    "https://upstream.example/token",
				RedirectURL: "https://auth.example.com/oauth/testprov/callback",
				Scopes:      []string{"openid", "email"},
			},
		}
	}, webExtra)
}

func stateCookieMaxAge(t *testing.T, env *webEnv) int {
	t.Helper()
	resp := env.get(t, "/oauth/testprov/begin")
	defer func() { _ = resp.Body.Close() }()
	mustStatus(t, resp, http.StatusSeeOther, "oauth begin")
	for _, c := range resp.Cookies() {
		if c.Name == broker.OAuthStateCookieName {
			return c.MaxAge
		}
	}
	t.Fatalf("state cookie not set")
	return 0
}

func TestStateCookieTTLFromConfig(t *testing.T) {
	t.Run("from config", func(t *testing.T) {
		env := newOAuthEnv(t, func(cfg *Config) { cfg.StateCookieTTL = 42 * time.Minute })
		if got := stateCookieMaxAge(t, env); got != 2520 {
			t.Fatalf("state cookie MaxAge = %d, want 2520", got)
		}
	})
	t.Run("zero config uses default", func(t *testing.T) {
		env := newOAuthEnv(t, nil)
		if got := stateCookieMaxAge(t, env); got != 600 {
			t.Fatalf("state cookie MaxAge = %d, want 600", got)
		}
	})
}

func TestStateCookieTTLFallback(t *testing.T) {
	// Прямая проверка fallback: нулевой конфиг -> константа дефолта.
	env := newWebEnv(t)
	env.server.cfg.cfg.StateCookieTTL = 0
	if got := env.server.stateCookieTTL(); got != defaultStateCookieTTL {
		t.Fatalf("stateCookieTTL fallback = %v, want %v", got, defaultStateCookieTTL)
	}
}
