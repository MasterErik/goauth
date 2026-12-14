// Тесты loadConfig: обязательные переменные, дефолты, форматы master-key,
// невалидные значения (fail-fast), upstream OAuth-провайдеры из env.
package main

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func validEnv() map[string]string {
	return map[string]string{
		"DATABASE_URL":   "postgres://u:p@localhost:5432/goauth?sslmode=disable",
		"ISSUER":         "https://auth.example.com",
		"BASE_URL":       "https://auth.example.com",
		"APP_MASTER_KEY": strings.Repeat("ab", 32),
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(envMap(validEnv()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AccessTTL != 15*time.Minute {
		t.Fatalf("access ttl = %s", cfg.AccessTTL)
	}
	if cfg.RefreshTTL != 30*24*time.Hour {
		t.Fatalf("refresh ttl = %s", cfg.RefreshTTL)
	}
	if cfg.RefreshGrace != 10*time.Second {
		t.Fatalf("grace = %s", cfg.RefreshGrace)
	}
	if cfg.SessionAbsoluteTTL != 24*time.Hour || cfg.SessionIdleTTL != 12*time.Hour {
		t.Fatalf("session ttl = %s/%s", cfg.SessionAbsoluteTTL, cfg.SessionIdleTTL)
	}
	if cfg.UpstreamTimeout != 10*time.Second {
		t.Fatalf("upstream timeout = %s", cfg.UpstreamTimeout)
	}
	if cfg.MasterKeyID != "master" || len(cfg.MasterKey) != 32 {
		t.Fatalf("master key: id=%q len=%d", cfg.MasterKeyID, len(cfg.MasterKey))
	}
	if len(cfg.TrustedProxies) != 0 {
		t.Fatalf("trusted proxies not empty")
	}
	if cfg.PasswordSemaphore != 2 {
		t.Fatalf("semaphore = %d", cfg.PasswordSemaphore)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Fatalf("http addr = %q, want :8080", cfg.HTTPAddr)
	}
}

func TestLoadConfigMissingRequired(t *testing.T) {
	for _, name := range []string{"DATABASE_URL", "ISSUER", "BASE_URL", "APP_MASTER_KEY"} {
		env := validEnv()
		delete(env, name)
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Fatalf("missing %s: err = %v", name, err)
		}
	}
}

func TestLoadConfigInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		set  func(map[string]string)
		want string
	}{
		{"bad scheme issuer", func(e map[string]string) { e["ISSUER"] = "ftp://auth.example.com" }, "ISSUER"},
		{"issuer without host", func(e map[string]string) { e["ISSUER"] = "https://" }, "ISSUER"},
		{"relative issuer", func(e map[string]string) { e["ISSUER"] = "/auth" }, "ISSUER"},
		{"relative base url", func(e map[string]string) { e["BASE_URL"] = "/auth" }, "BASE_URL"},
		{"short master key", func(e map[string]string) { e["APP_MASTER_KEY"] = "abcd" }, "APP_MASTER_KEY"},
		{"bad master key", func(e map[string]string) { e["APP_MASTER_KEY"] = "!!not-hex!!" }, "APP_MASTER_KEY"},
		{"bad ttl", func(e map[string]string) { e["ACCESS_TTL"] = "notaduration" }, "ACCESS_TTL"},
		{"negative argon", func(e map[string]string) { e["ARGON_ITERATIONS"] = "-3" }, "ARGON_ITERATIONS"},
		{"argon parallelism overflow", func(e map[string]string) { e["ARGON_PARALLELISM"] = "256" }, "ARGON_PARALLELISM"},
		{"argon memory above max", func(e map[string]string) { e["ARGON_MEMORY_KIB"] = "1048577" }, "ARGON_MEMORY_KIB"},
		{"argon iterations above max", func(e map[string]string) { e["ARGON_ITERATIONS"] = "65" }, "ARGON_ITERATIONS"},
		{"zero semaphore cap", func(e map[string]string) { e["PASSWORD_SEMAPHORE_CAP"] = "0" }, "PASSWORD_SEMAPHORE_CAP"},
		{
			"idle above absolute",
			func(e map[string]string) {
				e["SESSION_IDLE_TTL"] = "48h"
			},
			"SESSION_IDLE_TTL",
		},
	}
	for _, tc := range cases {
		env := validEnv()
		tc.set(env)
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	env := validEnv()
	env["APP_MASTER_KEY_ID"] = "k2026"
	env["ACCESS_TTL"] = "10m"
	env["SESSION_IDLE_TTL"] = "1h"
	env["SESSION_ABSOLUTE_TTL"] = "2h"
	env["TRUSTED_PROXIES"] = "10.0.0.1, 10.0.0.0/8"
	env["ARGON_MEMORY_KIB"] = "131072"
	env["HTTP_ADDR"] = "127.0.0.1:9090"
	env["TELEGRAM_BOT_TOKEN"] = "123456:abc"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.HTTPAddr != "127.0.0.1:9090" {
		t.Fatalf("http addr = %q", cfg.HTTPAddr)
	}
	if cfg.MasterKeyID != "k2026" {
		t.Fatalf("key id = %q", cfg.MasterKeyID)
	}
	if cfg.AccessTTL != 10*time.Minute || cfg.SessionIdleTTL != time.Hour || cfg.SessionAbsoluteTTL != 2*time.Hour {
		t.Fatalf("ttl override failed")
	}
	if !cfg.TrustedProxies["10.0.0.1"] || !cfg.TrustedProxies["10.0.0.0/8"] || len(cfg.TrustedProxies) != 2 {
		t.Fatalf("trusted proxies = %v", cfg.TrustedProxies)
	}
	if cfg.Argon.Memory != 131072 {
		t.Fatalf("argon memory = %d", cfg.Argon.Memory)
	}
	if cfg.TelegramBotToken != "123456:abc" {
		t.Fatalf("telegram token not parsed")
	}
}

func TestLoadConfigTrustedProxies(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		valid bool
		want  int
	}{
		{"single ip", "10.0.0.1", true, 1},
		{"ip and cidr", "10.0.0.1, 10.0.0.0/8", true, 2},
		{"ipv6 cidr", "fd00::/64", true, 1},
		{"garbage", "proxy.example.com", false, 0},
		{"empty item", "10.0.0.1,,10.0.0.2", false, 0},
		{"whitespace only", "  ,  ", false, 0},
	}
	for _, tc := range cases {
		env := validEnv()
		env["TRUSTED_PROXIES"] = tc.raw
		cfg, err := loadConfig(envMap(env))
		if tc.valid {
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if len(cfg.TrustedProxies) != tc.want {
				t.Fatalf("%s: proxies = %d, want %d", tc.name, len(cfg.TrustedProxies), tc.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXIES") {
			t.Fatalf("%s: err = %v, want TRUSTED_PROXIES error", tc.name, err)
		}
	}
}

func TestLoadConfigIssuerHostMismatch(t *testing.T) {
	env := validEnv()
	env["BASE_URL"] = "https://other.example.com"
	_, err := loadConfig(envMap(env))
	if err == nil || !strings.Contains(err.Error(), "ISSUER") {
		t.Fatalf("err = %v, want ISSUER host mismatch", err)
	}
	env["BASE_URL"] = "https://auth.example.com:8443"
	if _, err := loadConfig(envMap(env)); err != nil {
		t.Fatalf("same host, different port: %v", err)
	}
}

func TestLoadConfigDuplicateProviderPrefix(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "Google,google"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g"
	env["OAUTH_GOOGLE_AUTH_URL"] = "https://g/auth"
	env["OAUTH_GOOGLE_TOKEN_URL"] = "https://g/token"
	_, err := loadConfig(envMap(env))
	if err == nil || !strings.Contains(err.Error(), "duplicate provider prefix") {
		t.Fatalf("err = %v, want duplicate provider prefix", err)
	}
	if !strings.Contains(err.Error(), `"GOOGLE"`) {
		t.Fatalf("err = %v, want GOOGLE prefix in message", err)
	}
}

func TestLoadConfigValidProviders(t *testing.T) {
	env := validEnv()
	env["TRUSTED_PROXIES"] = "10.0.0.1, fd00::/64"
	env["OAUTH_PROVIDER_IDS"] = "google,google-eu"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g1"
	env["OAUTH_GOOGLE_AUTH_URL"] = "https://g/auth"
	env["OAUTH_GOOGLE_TOKEN_URL"] = "https://g/token"
	env["OAUTH_GOOGLE_EU_CLIENT_ID"] = "g2"
	env["OAUTH_GOOGLE_EU_AUTH_URL"] = "https://g-eu/auth"
	env["OAUTH_GOOGLE_EU_TOKEN_URL"] = "https://g-eu/token"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 2 {
		t.Fatalf("providers = %d, want 2", len(cfg.OAuthProviders))
	}
	if len(cfg.TrustedProxies) != 2 {
		t.Fatalf("proxies = %d, want 2", len(cfg.TrustedProxies))
	}
}

func TestDecodeMasterKeyBase64(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i) + 1 // не hex-алфавит в сыром виде
	}
	enc := base64.StdEncoding.EncodeToString(key)
	got, err := decodeMasterKey(enc)
	if err != nil {
		t.Fatalf("base64 key: %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("len = %d", len(got))
	}
	if _, err := decodeMasterKey("zz"); err == nil {
		t.Fatalf("expected error")
	}
}

func TestProviderIDPrefix(t *testing.T) {
	cases := []struct{ in, want string }{
		{"google", "GOOGLE"},
		{"Google", "GOOGLE"},
		{"yandex-ru", "YANDEX_RU"},
		{"my.id2", "MY_ID2"},
		{"a  b", "A__B"}, // каждый не-алфанумерный символ -> '_'
		{"", ""},
	}
	for _, tc := range cases {
		if got := providerIDPrefix(tc.in); got != tc.want {
			t.Fatalf("providerIDPrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLoadConfigOAuthProviders(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "google, yandex-ru"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g-client"
	env["OAUTH_GOOGLE_ISSUER"] = "https://accounts.google.com"
	env["OAUTH_GOOGLE_AUTH_URL"] = "https://accounts.google.com/o/oauth2/v2/auth"
	env["OAUTH_GOOGLE_TOKEN_URL"] = "https://oauth2.googleapis.com/token"
	env["OAUTH_GOOGLE_TRUST_EMAIL_FOR_LINKING"] = "true"
	env["OAUTH_GOOGLE_SUBJECT_AS_SUB"] = "true"
	env["OAUTH_YANDEX_RU_CLIENT_ID"] = "y-client"
	env["OAUTH_YANDEX_RU_CLIENT_SECRET"] = "y-secret"
	env["OAUTH_YANDEX_RU_AUTH_URL"] = "https://oauth.yandex.ru/authorize"
	env["OAUTH_YANDEX_RU_TOKEN_URL"] = "https://oauth.yandex.ru/token"
	env["OAUTH_YANDEX_RU_JWKS_URL"] = "https://oauth.yandex.ru/jwks"
	env["OAUTH_YANDEX_RU_USERINFO_URL"] = "https://login.yandex.ru/info"
	env["OAUTH_YANDEX_RU_SCOPES"] = "login:email,login:info"
	env["OAUTH_YANDEX_RU_REDIRECT_URL"] = "https://auth.example.com/oauth/yandex-ru/cb"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 2 {
		t.Fatalf("providers = %d, want 2", len(cfg.OAuthProviders))
	}
	g := cfg.OAuthProviders[0]
	if g.ID != "google" || g.ClientID != "g-client" || g.ClientSecret != "" {
		t.Fatalf("google basic = %+v", g)
	}
	if g.Issuer != "https://accounts.google.com" || !g.OIDC {
		t.Fatalf("google oidc = %+v", g)
	}
	if g.JWKSURL != "" || g.UserInfoURL != "" {
		t.Fatalf("google urls = %q/%q", g.JWKSURL, g.UserInfoURL)
	}
	if !reflect.DeepEqual(g.Scopes, []string{"openid", "profile", "email"}) {
		t.Fatalf("google scopes = %v", g.Scopes)
	}
	if g.RedirectURL != "https://auth.example.com/oauth/google/callback" {
		t.Fatalf("google redirect = %q", g.RedirectURL)
	}
	if !g.TrustEmailForLinking || !g.SubjectAsSub {
		t.Fatalf("google flags = %+v", g)
	}
	y := cfg.OAuthProviders[1]
	if y.ID != "yandex-ru" || y.ClientID != "y-client" || y.ClientSecret != "y-secret" {
		t.Fatalf("yandex basic = %+v", y)
	}
	if y.OIDC {
		t.Fatalf("yandex oidc without issuer = true")
	}
	if !reflect.DeepEqual(y.Scopes, []string{"login:email", "login:info"}) {
		t.Fatalf("yandex scopes = %v", y.Scopes)
	}
	if y.RedirectURL != "https://auth.example.com/oauth/yandex-ru/cb" {
		t.Fatalf("yandex redirect = %q", y.RedirectURL)
	}
	if y.JWKSURL != "https://oauth.yandex.ru/jwks" || y.UserInfoURL != "https://login.yandex.ru/info" {
		t.Fatalf("yandex urls = %q/%q", y.JWKSURL, y.UserInfoURL)
	}
}

func TestLoadConfigOAuthFailFast(t *testing.T) {
	cases := []struct {
		name string
		set  func(map[string]string)
		want string
	}{
		{"missing client id", func(e map[string]string) { delete(e, "OAUTH_GOOGLE_CLIENT_ID") }, "OAUTH_GOOGLE_CLIENT_ID"},
		{"missing auth url", func(e map[string]string) { delete(e, "OAUTH_GOOGLE_AUTH_URL") }, "OAUTH_GOOGLE_AUTH_URL"},
		{"missing token url", func(e map[string]string) { delete(e, "OAUTH_GOOGLE_TOKEN_URL") }, "OAUTH_GOOGLE_TOKEN_URL"},
		{"broken bool", func(e map[string]string) { e["OAUTH_GOOGLE_TRUST_EMAIL_FOR_LINKING"] = "maybe" }, "OAUTH_GOOGLE_TRUST_EMAIL_FOR_LINKING"},
		{"broken second provider", func(e map[string]string) { delete(e, "OAUTH_YANDEX_RU_TOKEN_URL") }, "OAUTH_YANDEX_RU_TOKEN_URL"},
	}
	base := func(e map[string]string) {
		e["OAUTH_PROVIDER_IDS"] = "google,yandex-ru"
		e["OAUTH_GOOGLE_CLIENT_ID"] = "g"
		e["OAUTH_GOOGLE_AUTH_URL"] = "https://g/auth"
		e["OAUTH_GOOGLE_TOKEN_URL"] = "https://g/token"
		e["OAUTH_YANDEX_RU_CLIENT_ID"] = "y"
		e["OAUTH_YANDEX_RU_AUTH_URL"] = "https://y/auth"
		e["OAUTH_YANDEX_RU_TOKEN_URL"] = "https://y/token"
	}
	for _, tc := range cases {
		env := validEnv()
		base(env)
		tc.set(env)
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
	}
}

func TestLoadConfigHTTPIssuer(t *testing.T) {
	env := validEnv()
	env["ISSUER"] = "http://localhost:8080"
	env["BASE_URL"] = "http://localhost:8080"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("http issuer: %v", err)
	}
	if cfg.Issuer != "http://localhost:8080" {
		t.Fatalf("issuer = %q", cfg.Issuer)
	}
}

func TestLoadConfigArgonBounds(t *testing.T) {
	cases := []struct {
		name  string
		key   string
		val   string
		valid bool
	}{
		{"memory min", "ARGON_MEMORY_KIB", "1", true},
		{"memory max", "ARGON_MEMORY_KIB", "1048576", true},
		{"memory zero", "ARGON_MEMORY_KIB", "0", false},
		{"memory over", "ARGON_MEMORY_KIB", "1048577", false},
		{"iter min", "ARGON_ITERATIONS", "1", true},
		{"iter max", "ARGON_ITERATIONS", "64", true},
		{"iter zero", "ARGON_ITERATIONS", "0", false},
		{"iter over", "ARGON_ITERATIONS", "65", false},
		{"par min", "ARGON_PARALLELISM", "1", true},
		{"par max", "ARGON_PARALLELISM", "255", true},
		{"par zero", "ARGON_PARALLELISM", "0", false},
		{"par over", "ARGON_PARALLELISM", "256", false},
	}
	for _, tc := range cases {
		env := validEnv()
		env[tc.key] = tc.val
		_, err := loadConfig(envMap(env))
		if tc.valid && err != nil {
			t.Fatalf("%s: unexpected err: %v", tc.name, err)
		}
		if !tc.valid && (err == nil || !strings.Contains(err.Error(), tc.key)) {
			t.Fatalf("%s: err = %v, want %s error", tc.name, err, tc.key)
		}
	}
}

func TestLoadConfigOAuthAggregateErrors(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "google"
	env["OAUTH_GOOGLE_TRUST_EMAIL_FOR_LINKING"] = "notabool"
	_, err := loadConfig(envMap(env))
	if err == nil {
		t.Fatalf("expected aggregated error")
	}
	for _, want := range []string{"OAUTH_GOOGLE_CLIENT_ID", "OAUTH_GOOGLE_AUTH_URL", "OAUTH_GOOGLE_TOKEN_URL", "OAUTH_GOOGLE_TRUST_EMAIL_FOR_LINKING"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %s: %v", want, err)
		}
	}
}
