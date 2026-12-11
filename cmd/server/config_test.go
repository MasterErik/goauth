// Тесты loadConfig: обязательные переменные, дефолты, форматы master-key,
// невалидные значения (fail-fast).
package main

import (
	"encoding/base64"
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
	if cfg.MasterKeyID != "master" || len(cfg.MasterKey) != 32 {
		t.Fatalf("master key: id=%q len=%d", cfg.MasterKeyID, len(cfg.MasterKey))
	}
	if len(cfg.TrustedProxies) != 0 {
		t.Fatalf("trusted proxies not empty")
	}
	if cfg.PasswordSemaphore != 2 {
		t.Fatalf("semaphore = %d", cfg.PasswordSemaphore)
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
		{"http issuer", func(e map[string]string) { e["ISSUER"] = "http://auth.example.com" }, "ISSUER"},
		{"relative base url", func(e map[string]string) { e["BASE_URL"] = "/auth" }, "BASE_URL"},
		{"short master key", func(e map[string]string) { e["APP_MASTER_KEY"] = "abcd" }, "APP_MASTER_KEY"},
		{"bad master key", func(e map[string]string) { e["APP_MASTER_KEY"] = "!!not-hex!!" }, "APP_MASTER_KEY"},
		{"bad ttl", func(e map[string]string) { e["ACCESS_TTL"] = "notaduration" }, "ACCESS_TTL"},
		{"negative argon", func(e map[string]string) { e["ARGON_ITERATIONS"] = "-3" }, "ARGON_ITERATIONS"},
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
	env["TELEGRAM_BOT_TOKEN"] = "123456:abc"
	cfg, err := loadConfig(envMap(env))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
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
