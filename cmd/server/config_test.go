// Тесты loadConfig: обязательные переменные, дефолты, форматы master-key,
// невалидные значения (fail-fast), upstream OAuth-провайдеры из env.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	env["OAUTH_TRUST_EMAIL_PROVIDER_IDS"] = "google"
	env["OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"] = "google"
	env["OAUTH_GOOGLE_CLIENT_ID"] = "g-client"
	env["OAUTH_YANDEX_RU_CLIENT_ID"] = "y-client"
	env["OAUTH_YANDEX_RU_CLIENT_SECRET"] = "y-secret"
	env["OAUTH_YANDEX_RU_AUTH_URL"] = "https://oauth.yandex.ru/authorize"
	env["OAUTH_YANDEX_RU_TOKEN_URL"] = "https://oauth.yandex.ru/token"
	env["OAUTH_YANDEX_RU_JWKS_URL"] = "https://oauth.yandex.ru/jwks"
	env["OAUTH_YANDEX_RU_USERINFO_URL"] = "https://login.yandex.ru/info"
	env["OAUTH_YANDEX_RU_SCOPES"] = "login:email,login:info"
	// Устаревший OAUTH_<ID>_REDIRECT_URL игнорируется: callback всегда строится от BASE_URL.
	env["OAUTH_YANDEX_RU_REDIRECT_URL"] = "https://evil.example.com/cb"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 2 {
		t.Fatalf("providers = %d, want 2", len(cfg.OAuthProviders))
	}
	g := cfg.OAuthProviders[0]
	if g.ID != "google" || g.Kind != "google" || g.ClientID != "g-client" || g.ClientSecret != "" {
		t.Fatalf("google basic = %+v", g)
	}
	if g.Issuer != "https://accounts.google.com" || !g.OIDC {
		t.Fatalf("google oidc = %+v", g)
	}
	if g.AuthURL != "https://accounts.google.com/o/oauth2/v2/auth" || g.TokenURL != "https://oauth2.googleapis.com/token" {
		t.Fatalf("google preset endpoints = %q/%q", g.AuthURL, g.TokenURL)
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
	if y.ID != "yandex-ru" || y.Kind != "oauth2" || y.ClientID != "y-client" || y.ClientSecret != "y-secret" {
		t.Fatalf("yandex basic = %+v", y)
	}
	if y.OIDC {
		t.Fatalf("yandex oidc without issuer = true")
	}
	if !reflect.DeepEqual(y.Scopes, []string{"login:email", "login:info"}) {
		t.Fatalf("yandex scopes = %v", y.Scopes)
	}
	if y.RedirectURL != "https://auth.example.com/oauth/yandex-ru/callback" {
		t.Fatalf("yandex redirect = %q", y.RedirectURL)
	}
	if y.JWKSURL != "https://oauth.yandex.ru/jwks" || y.UserInfoURL != "https://login.yandex.ru/info" {
		t.Fatalf("yandex urls = %q/%q", y.JWKSURL, y.UserInfoURL)
	}
	if y.TrustEmailForLinking || y.SubjectAsSub {
		t.Fatalf("yandex flags = %+v", y)
	}
}

func TestLoadConfigOAuthFailFast(t *testing.T) {
	cases := []struct {
		name string
		set  func(map[string]string)
		want string
	}{
		{"missing client id", func(e map[string]string) { delete(e, "OAUTH_GOOGLE_CLIENT_ID") }, "OAUTH_GOOGLE_CLIENT_ID"},
		{"missing auth url non-oidc", func(e map[string]string) { delete(e, "OAUTH_YANDEX_RU_AUTH_URL") }, "OAUTH_YANDEX_RU_AUTH_URL"},
		{"missing token url non-oidc", func(e map[string]string) { delete(e, "OAUTH_YANDEX_RU_TOKEN_URL") }, "OAUTH_YANDEX_RU_TOKEN_URL"},
		{"broken bool", func(e map[string]string) { e["OAUTH_GOOGLE_OIDC"] = "maybe" }, "OAUTH_GOOGLE_OIDC"},
		{"bad kind", func(e map[string]string) { e["OAUTH_YANDEX_RU_KIND"] = "saml" }, "OAUTH_YANDEX_RU_KIND"},
		{"oidc kind without issuer", func(e map[string]string) { e["OAUTH_YANDEX_RU_KIND"] = "oidc" }, "OAUTH_YANDEX_RU_ISSUER"},
		{"invalid trust policy id", func(e map[string]string) { e["OAUTH_TRUST_EMAIL_PROVIDER_IDS"] = "google,typo" }, "OAUTH_TRUST_EMAIL_PROVIDER_IDS"},
		{"empty trust policy item", func(e map[string]string) { e["OAUTH_TRUST_EMAIL_PROVIDER_IDS"] = "google,,yandex-ru" }, "OAUTH_TRUST_EMAIL_PROVIDER_IDS"},
		{"invalid subject policy id", func(e map[string]string) { e["OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"] = "unknown" }, "OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"},
		{"invalid emails url", func(e map[string]string) { e["OAUTH_YANDEX_RU_EMAILS_URL"] = "/relative" }, "OAUTH_YANDEX_RU_EMAILS_URL"},
		{"invalid issuer url", func(e map[string]string) { e["OAUTH_YANDEX_RU_ISSUER"] = "ftp://bad" }, "OAUTH_YANDEX_RU_ISSUER"},
	}
	base := func(e map[string]string) {
		e["OAUTH_PROVIDER_IDS"] = "google,yandex-ru"
		e["OAUTH_GOOGLE_CLIENT_ID"] = "g"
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

func TestLoadConfigPolicyWithoutProviders(t *testing.T) {
	for _, key := range []string{"OAUTH_TRUST_EMAIL_PROVIDER_IDS", "OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"} {
		env := validEnv()
		env[key] = "google"
		_, err := loadConfig(envMap(env))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("%s without OAUTH_PROVIDER_IDS: err = %v", key, err)
		}
	}
}

func TestLoadConfigPresetsAndFiveProviders(t *testing.T) {
	env := validEnv()
	env["BASE_URL"] = "https://auth.example.com/"
	env["OAUTH_PROVIDER_IDS"] = "google,github,keycloak,gitlab,yandex"
	env["OAUTH_TRUST_EMAIL_PROVIDER_IDS"] = "google, github, keycloak"
	env["OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS"] = "keycloak"

	env["OAUTH_GOOGLE_CLIENT_ID"] = "g-id"
	env["OAUTH_GOOGLE_CLIENT_SECRET"] = "g-sec"

	env["OAUTH_GITHUB_CLIENT_ID"] = "gh-id"
	env["OAUTH_GITHUB_CLIENT_SECRET"] = "gh-sec"

	// OIDC с ISSUER без AUTH_URL/TOKEN_URL (заполняются discovery в main.go).
	env["OAUTH_KEYCLOAK_ISSUER"] = "https://sso.corp.example/realms/main"
	env["OAUTH_KEYCLOAK_CLIENT_ID"] = "kc-id"
	env["OAUTH_KEYCLOAK_CLIENT_SECRET"] = "kc-sec"

	// Явный KIND=oidc с кастомными scopes.
	env["OAUTH_GITLAB_KIND"] = "oidc"
	env["OAUTH_GITLAB_ISSUER"] = "https://gitlab.example.com"
	env["OAUTH_GITLAB_CLIENT_ID"] = "gl-id"
	env["OAUTH_GITLAB_SCOPES"] = "openid,read_user,email"

	// Обычный OAuth2 с EMAILS_URL.
	env["OAUTH_YANDEX_CLIENT_ID"] = "ya-id"
	env["OAUTH_YANDEX_CLIENT_SECRET"] = "ya-sec"
	env["OAUTH_YANDEX_AUTH_URL"] = "https://oauth.yandex.ru/authorize"
	env["OAUTH_YANDEX_TOKEN_URL"] = "https://oauth.yandex.ru/token"
	env["OAUTH_YANDEX_USERINFO_URL"] = "https://login.yandex.ru/info"
	env["OAUTH_YANDEX_EMAILS_URL"] = "https://login.yandex.ru/emails"
	env["OAUTH_YANDEX_SCOPES"] = "login:email,login:info"

	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.OAuthProviders) != 5 {
		t.Fatalf("providers = %d, want 5", len(cfg.OAuthProviders))
	}

	gh := cfg.OAuthProviders[1]
	if gh.ID != "github" || gh.Kind != "github" || gh.OIDC {
		t.Fatalf("github = %+v", gh)
	}
	if gh.AuthURL != "https://github.com/login/oauth/authorize" ||
		gh.TokenURL != "https://github.com/login/oauth/access_token" ||
		gh.UserInfoURL != "https://api.github.com/user" ||
		gh.EmailsURL != "https://api.github.com/user/emails" {
		t.Fatalf("github urls = %+v", gh)
	}
	if !reflect.DeepEqual(gh.Scopes, []string{"read:user", "user:email"}) {
		t.Fatalf("github scopes = %v", gh.Scopes)
	}
	if !gh.TrustEmailForLinking || gh.SubjectAsSub {
		t.Fatalf("github policy = %+v", gh)
	}
	if gh.RedirectURL != "https://auth.example.com/oauth/github/callback" {
		t.Fatalf("github redirect = %q", gh.RedirectURL)
	}

	kc := cfg.OAuthProviders[2]
	if kc.Kind != "oidc" || !kc.OIDC || kc.AuthURL != "" || kc.TokenURL != "" {
		t.Fatalf("keycloak = %+v", kc)
	}
	if !kc.TrustEmailForLinking || !kc.SubjectAsSub {
		t.Fatalf("keycloak policy = %+v", kc)
	}

	gl := cfg.OAuthProviders[3]
	if gl.Kind != "oidc" || !gl.OIDC || !reflect.DeepEqual(gl.Scopes, []string{"openid", "read_user", "email"}) {
		t.Fatalf("gitlab = %+v", gl)
	}
	if gl.TrustEmailForLinking || gl.SubjectAsSub {
		t.Fatalf("gitlab policy = %+v", gl)
	}

	ya := cfg.OAuthProviders[4]
	if ya.Kind != "oauth2" || ya.OIDC || ya.EmailsURL != "https://login.yandex.ru/emails" {
		t.Fatalf("yandex = %+v", ya)
	}
}

func TestLoadConfigPresetKindOverride(t *testing.T) {
	env := validEnv()
	env["OAUTH_PROVIDER_IDS"] = "gh-ent"
	env["OAUTH_GH_ENT_KIND"] = "github"
	env["OAUTH_GH_ENT_CLIENT_ID"] = "ent-id"
	env["OAUTH_GH_ENT_AUTH_URL"] = "https://ghe.corp/login/oauth/authorize"
	env["OAUTH_GH_ENT_TOKEN_URL"] = "https://ghe.corp/login/oauth/access_token"
	env["OAUTH_GH_ENT_USERINFO_URL"] = "https://ghe.corp/api/v3/user"
	env["OAUTH_GH_ENT_EMAILS_URL"] = "https://ghe.corp/api/v3/user/emails"

	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	p := cfg.OAuthProviders[0]
	if p.Kind != "github" || p.OIDC || p.AuthURL != "https://ghe.corp/login/oauth/authorize" ||
		p.EmailsURL != "https://ghe.corp/api/v3/user/emails" {
		t.Fatalf("gh-ent = %+v", p)
	}
	if !reflect.DeepEqual(p.Scopes, []string{"read:user", "user:email"}) {
		t.Fatalf("gh-ent scopes = %v", p.Scopes)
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
	env["OAUTH_PROVIDER_IDS"] = "custom"
	env["OAUTH_CUSTOM_OIDC"] = "notabool"
	_, err := loadConfig(envMap(env))
	if err == nil {
		t.Fatalf("expected aggregated error")
	}
	for _, want := range []string{"OAUTH_CUSTOM_CLIENT_ID", "OAUTH_CUSTOM_AUTH_URL", "OAUTH_CUSTOM_TOKEN_URL", "OAUTH_CUSTOM_OIDC"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error missing %s: %v", want, err)
		}
	}
}

func TestResolveOIDCDiscoverySuccessAndPreserveExisting(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/main/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		hits++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "http://" + r.Host + "/realms/main",
			"authorization_endpoint": "https://idp.example.com/auth",
			"token_endpoint":         "https://idp.example.com/token",
			"jwks_uri":               "https://idp.example.com/jwks",
			"userinfo_endpoint":      "https://idp.example.com/userinfo",
		})
	}))
	defer srv.Close()

	issuer := srv.URL + "/realms/main"
	cfg := Config{
		UpstreamTimeout: 2 * time.Second,
		OAuthProviders: []OAuthProviderConfig{
			{
				ID:          "keycloak",
				OIDC:        true,
				Issuer:      issuer,
				UserInfoURL: "https://override.example.com/userinfo", // уже задан — не перезаписывается
			},
			{
				ID:       "google-explicit",
				OIDC:     true,
				Issuer:   "https://accounts.google.com",
				AuthURL:  "https://accounts.google.com/o/oauth2/v2/auth",
				TokenURL: "https://oauth2.googleapis.com/token",
			},
			{
				ID:       "github",
				OIDC:     false,
				AuthURL:  "https://github.com/login/oauth/authorize",
				TokenURL: "https://github.com/login/oauth/access_token",
			},
		},
	}

	if err := resolveOIDCDiscovery(context.Background(), &cfg); err != nil {
		t.Fatalf("resolveOIDCDiscovery: %v", err)
	}
	if hits != 1 {
		t.Fatalf("discovery hits = %d, want 1", hits)
	}
	kc := cfg.OAuthProviders[0]
	if kc.AuthURL != "https://idp.example.com/auth" ||
		kc.TokenURL != "https://idp.example.com/token" ||
		kc.JWKSURL != "https://idp.example.com/jwks" ||
		kc.UserInfoURL != "https://override.example.com/userinfo" {
		t.Fatalf("discovered keycloak = %+v", kc)
	}
}

func TestResolveOIDCDiscoveryErrors(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
		handler func(srvURL string) http.HandlerFunc
		want    string
	}{
		{
			name:    "issuer mismatch",
			timeout: 2 * time.Second,
			handler: func(_ string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":                 "https://evil.example.com",
						"authorization_endpoint": "https://idp.example.com/auth",
						"token_endpoint":         "https://idp.example.com/token",
					})
				}
			},
			want: "issuer mismatch",
		},
		{
			name:    "invalid authorization_endpoint",
			timeout: 2 * time.Second,
			handler: func(srvURL string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":                 srvURL,
						"authorization_endpoint": "javascript:alert(1)",
						"token_endpoint":         "https://idp.example.com/token",
					})
				}
			},
			want: "authorization_endpoint",
		},
		{
			name:    "invalid jwks_uri",
			timeout: 2 * time.Second,
			handler: func(srvURL string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]string{
						"issuer":                 srvURL,
						"authorization_endpoint": "https://idp.example.com/auth",
						"token_endpoint":         "https://idp.example.com/token",
						"jwks_uri":               "/relative/jwks",
					})
				}
			},
			want: "jwks_uri",
		},
		{
			name:    "non-200 status",
			timeout: 2 * time.Second,
			handler: func(_ string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					http.Error(w, "unavailable", http.StatusBadGateway)
				}
			},
			want: "status 502",
		},
		{
			name:    "oversized response",
			timeout: 2 * time.Second,
			handler: func(srvURL string) http.HandlerFunc {
				return func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write([]byte(`{"issuer":"` + srvURL + `","padding":"` + strings.Repeat("a", 260<<10) + `"}`))
				}
			},
			want: "discovery decode",
		},
		{
			name:    "timeout",
			timeout: 50 * time.Millisecond,
			handler: func(_ string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					select {
					case <-r.Context().Done():
					case <-time.After(500 * time.Millisecond):
					}
				}
			},
			want: "discovery request",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srvURL string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tc.handler(srvURL)(w, r)
			}))
			srvURL = srv.URL
			defer srv.Close()

			cfg := Config{
				UpstreamTimeout: tc.timeout,
				OAuthProviders: []OAuthProviderConfig{
					{ID: "kc", OIDC: true, Issuer: srv.URL},
				},
			}
			err := resolveOIDCDiscovery(context.Background(), &cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}
