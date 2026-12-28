package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEnvFile(t *testing.T) {
	content := "\xef\xbb\xbf# leading comment\r\n" +
		"\r\n" +
		"export DATABASE_URL=\"postgres://u:p@db:5432/goauth?sslmode=require\"\r\n" +
		"ISSUER='https://auth.example.com'\r\n" +
		"BASE_URL=https://auth.example.com # trailing comment\r\n" +
		"PASSWORD_WITH_HASH=pass#123\r\n" +
		"QUOTED_ESCAPES=\"line1\\nline2\\\"q\\\"\\\\\"\r\n" +
		"EMPTY=\r\n" +
		"DUP=first\r\n" +
		"DUP=second\r\n"

	got, err := parseEnvFile(content)
	if err != nil {
		t.Fatalf("parseEnvFile: %v", err)
	}
	want := map[string]string{
		"DATABASE_URL":       "postgres://u:p@db:5432/goauth?sslmode=require",
		"ISSUER":             "https://auth.example.com",
		"BASE_URL":           "https://auth.example.com",
		"PASSWORD_WITH_HASH": "pass#123",
		"QUOTED_ESCAPES":     "line1\nline2\"q\"\\",
		"EMPTY":              "",
		"DUP":                "second",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %q, want %q", k, got[k], w)
		}
	}
}

func TestParseEnvFileErrorsDoNotLeakSecrets(t *testing.T) {
	const secret = "SUPER_SECRET_SHOULD_NOT_APPEAR"
	cases := []string{
		"NO_EQUALS_HERE_" + secret,
		"1INVALID=" + secret,
		"KEY=\"" + secret,
		"KEY='" + secret,
		"KEY=\"ok\" trailing_" + secret,
		"KEY='ok' trailing_" + secret,
	}
	for _, raw := range cases {
		_, err := parseEnvFile(raw)
		if err == nil {
			t.Fatalf("expected error for %q", raw)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked secret: %v", err)
		}
	}
}

func TestResolveEnvLookupPrecedence(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "external.env")
	err := os.WriteFile(envPath, []byte("ISSUER='https://from-file.example'\nHTTP_ADDR=:9090\nGOMEMLIMIT=72MiB\n"), 0o600)
	if err != nil {
		t.Fatalf("write env file: %v", err)
	}

	lookup := func(k string) (string, bool) {
		switch k {
		case "ENV_FILE":
			return envPath, true
		case "ISSUER":
			return "https://from-os.example", true
		default:
			return "", false
		}
	}
	getenv, fileVars, src, err := resolveEnvLookup("", lookup)
	if err != nil {
		t.Fatalf("resolveEnvLookup: %v", err)
	}
	if src != envPath {
		t.Fatalf("source = %q, want %q", src, envPath)
	}
	if getenv("ISSUER") != "https://from-os.example" {
		t.Fatalf("OS env must take precedence, got %q", getenv("ISSUER"))
	}
	if getenv("HTTP_ADDR") != ":9090" {
		t.Fatalf("HTTP_ADDR = %q, want :9090", getenv("HTTP_ADDR"))
	}
	if err := validateMemLimitFromEnvFile(lookup, fileVars); err != nil {
		t.Fatalf("validateMemLimitFromEnvFile: %v", err)
	}

	if _, _, _, err := resolveEnvLookup(filepath.Join(dir, "missing.env"), nil); err == nil {
		t.Fatal("expected error for missing env file")
	}
	if _, _, _, err := resolveEnvLookup(dir, nil); err == nil {
		t.Fatal("expected error for directory env path")
	}
}

func TestParseMemLimit(t *testing.T) {
	for raw, want := range map[string]int64{
		"512B":    512,
		"1024KiB": 1024 * 1024,
		"96MiB":   96 << 20,
		"2GiB":    2 << 30,
		"1048576": 1048576,
	} {
		got, err := parseMemLimit(raw)
		if err != nil || got != want {
			t.Fatalf("parseMemLimit(%q) = (%d, %v), want %d", raw, got, err, want)
		}
	}
	for _, bad := range []string{"", "0", "-10MiB", "96MB", "abc"} {
		if _, err := parseMemLimit(bad); err == nil {
			t.Fatalf("parseMemLimit(%q) expected error", bad)
		}
	}
}

func TestExecuteCheckConfigWithExternalEnvFile(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "prod.env")
	masterKey := strings.Repeat("cd", 32)
	smtpPass := "SMTP_PASS_SENTINEL"
	dbPass := "DB_PASS_SENTINEL"
	content := "" +
		"DATABASE_URL='postgres://goauth:" + dbPass + "@db.internal:5432/goauth?sslmode=require'\n" +
		"ISSUER=https://auth.example.com\n" +
		"BASE_URL=https://auth.example.com\n" +
		"APP_MASTER_KEY=" + masterKey + "\n" +
		"AUTO_MIGRATE=true\n" +
		"GOMEMLIMIT=72MiB\n" +
		"MAILER=smtp\n" +
		"SMTP_HOST=smtp.example.com\n" +
		"SMTP_FROM=noreply@example.com\n" +
		"SMTP_USER=mailer\n" +
		"SMTP_PASS=" + smtpPass + "\n" +
		"OIDC_CLIENTS=dieza-omr,omr-ios\n" +
		"OIDC_CLIENT_DIEZA_OMR_REDIRECT_URIS=https://app.example.com/cb\n" +
		"OIDC_CLIENT_OMR_IOS_APPLICATION_TYPE=native\n" +
		"OIDC_CLIENT_OMR_IOS_REDIRECT_URIS=scoreomr://auth/callback\n"
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write env: %v", err)
	}

	var out bytes.Buffer
	err := execute([]string{"-env-file", envPath, "-check-config"}, func(string) (string, bool) { return "", false }, &out)
	if err != nil {
		t.Fatalf("execute -check-config: %v", err)
	}
	text := out.String()
	for _, want := range []string{`"status": "ok"`, `"auto_migrate": true`, `"dieza-omr"`, `"omr-ios"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("output missing %s:\n%s", want, text)
		}
	}
	for _, secret := range []string{masterKey, smtpPass, dbPass} {
		if strings.Contains(text, secret) {
			t.Fatalf("check-config leaked secret %q", secret)
		}
	}
}

func TestExecuteFlagValidation(t *testing.T) {
	noEnv := func(string) (string, bool) { return "", false }
	for _, args := range [][]string{
		{"-healthcheck", "-migrate"},
		{"-check-config", "-migrate"},
		{"-register-client", "-redirect-uris", "https://app.example.com/cb"},
		{"-register-client", "-client-id", "app"},
		{"unexpected-positional-arg"},
	} {
		var out bytes.Buffer
		if err := execute(args, noEnv, &out); err == nil {
			t.Fatalf("execute(%v) expected error", args)
		}
	}
}
