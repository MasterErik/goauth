// Загрузка внешнего .env-файла (-env-file / ENV_FILE) с приоритетом
// явных переменных окружения процесса (docker run -e / --env-file).
package main

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

const maxEnvFileBytes = 1 << 20 // 1 MiB — защита от случайной передачи большого бинарного файла

func resolveEnvLookup(flagPath string, lookupEnv func(string) (string, bool)) (func(string) string, map[string]string, string, error) {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	path := strings.TrimSpace(flagPath)
	if path == "" {
		if v, ok := lookupEnv("ENV_FILE"); ok {
			path = strings.TrimSpace(v)
		}
	}
	if path == "" {
		return func(k string) string {
			v, _ := lookupEnv(k)
			return v
		}, nil, "", nil
	}
	fileVars, err := loadEnvFile(path)
	if err != nil {
		return nil, nil, "", err
	}
	return composeGetenv(lookupEnv, fileVars), fileVars, path, nil
}

func composeGetenv(lookupEnv func(string) (string, bool), fileVars map[string]string) func(string) string {
	return func(key string) string {
		if lookupEnv != nil {
			if v, ok := lookupEnv(key); ok {
				return v
			}
		}
		return fileVars[key]
	}
}

// loadEnvFile разбирает .env-файл (UTF-8 BOM, LF/CRLF, # комментарии,
// опциональный префикс export, значения без кавычек / в '...' / "...").
// Значения секретов в сообщения об ошибках не попадают.
func loadEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("env file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }() // закрытие открытого только на чтение файла

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("env file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("env file %q: is a directory", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxEnvFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("env file %q: %w", path, err)
	}
	if len(data) > maxEnvFileBytes {
		return nil, fmt.Errorf("env file %q exceeds %d bytes", path, maxEnvFileBytes)
	}
	return parseEnvFile(string(data))
}

func parseEnvFile(content string) (map[string]string, error) {
	content = strings.TrimPrefix(content, "\xef\xbb\xbf")
	content = strings.ReplaceAll(content, "\r\n", "\n")
	content = strings.ReplaceAll(content, "\r", "\n")

	vars := map[string]string{}
	lines := strings.Split(content, "\n")
	for idx, rawLine := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimLeft(rawLine, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export") && len(trimmed) > len("export") && (trimmed[6] == ' ' || trimmed[6] == '\t') {
			trimmed = strings.TrimLeft(trimmed[len("export"):], " \t")
		}
		rawKey, rawVal, ok := strings.Cut(trimmed, "=")
		if !ok {
			return nil, fmt.Errorf("env file line %d: missing '='", lineNum)
		}
		key := strings.TrimSpace(rawKey)
		if !isValidEnvKey(key) {
			return nil, fmt.Errorf("env file line %d: invalid variable name", lineNum)
		}
		val, err := parseEnvValue(rawVal)
		if err != nil {
			return nil, fmt.Errorf("env file line %d (%s): %w", lineNum, key, err)
		}
		vars[key] = val
	}
	return vars, nil
}

func isValidEnvKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func parseEnvValue(raw string) (string, error) {
	s := strings.TrimLeft(raw, " \t")
	if s == "" {
		return "", nil
	}
	switch s[0] {
	case '"':
		return parseDoubleQuotedEnv(s[1:])
	case '\'':
		return parseSingleQuotedEnv(s[1:])
	default:
		// Inline-комментарий обрезается только после пробела/таба, чтобы '#'
		// внутри URL-фрагментов или паролей сохранялся как есть.
		for i := 0; i < len(s); i++ {
			if s[i] == '#' && i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
				s = s[:i]
				break
			}
		}
		return strings.TrimRight(s, " \t"), nil
	}
}

func parseDoubleQuotedEnv(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			rest := strings.TrimLeft(s[i+1:], " \t")
			if rest != "" && !strings.HasPrefix(rest, "#") {
				return "", errors.New("unexpected characters after closing double quote")
			}
			return b.String(), nil
		}
		if ch == '\\' {
			if i+1 >= len(s) {
				return "", errors.New("dangling escape in double-quoted value")
			}
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '"':
				b.WriteByte(s[i])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(ch)
	}
	return "", errors.New("unterminated double-quoted value")
}

func parseSingleQuotedEnv(s string) (string, error) {
	end := strings.IndexByte(s, '\'')
	if end < 0 {
		return "", errors.New("unterminated single-quoted value")
	}
	rest := strings.TrimLeft(s[end+1:], " \t")
	if rest != "" && !strings.HasPrefix(rest, "#") {
		return "", errors.New("unexpected characters after closing single quote")
	}
	return s[:end], nil
}

// validateMemLimitFromEnvFile проверяет GOMEMLIMIT из внешнего .env без побочных эффектов.
func validateMemLimitFromEnvFile(lookupEnv func(string) (string, bool), fileVars map[string]string) error {
	_, _, err := resolveMemLimitFromEnvFile(lookupEnv, fileVars)
	return err
}

// applyMemLimitFromEnvFile применяет GOMEMLIMIT из внешнего .env (если
// переменная не задана в окружении процесса до старта Go runtime).
func applyMemLimitFromEnvFile(lookupEnv func(string) (string, bool), fileVars map[string]string) error {
	bytes, ok, err := resolveMemLimitFromEnvFile(lookupEnv, fileVars)
	if err != nil || !ok {
		return err
	}
	debug.SetMemoryLimit(bytes)
	return nil
}

func resolveMemLimitFromEnvFile(lookupEnv func(string) (string, bool), fileVars map[string]string) (int64, bool, error) {
	if len(fileVars) == 0 {
		return 0, false, nil
	}
	if lookupEnv != nil {
		if _, ok := lookupEnv("GOMEMLIMIT"); ok {
			return 0, false, nil
		}
	}
	raw, ok := fileVars["GOMEMLIMIT"]
	if !ok || strings.TrimSpace(raw) == "" {
		return 0, false, nil
	}
	bytes, err := parseMemLimit(raw)
	if err != nil {
		return 0, false, fmt.Errorf("GOMEMLIMIT: %w", err)
	}
	return bytes, true, nil
}

func parseMemLimit(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty value")
	}
	var unit int64 = 1
	numStr := s
	for _, suf := range []struct {
		suffix string
		mult   int64
	}{
		{"TiB", 1 << 40},
		{"GiB", 1 << 30},
		{"MiB", 1 << 20},
		{"KiB", 1 << 10},
		{"B", 1},
	} {
		if trimmed, ok := strings.CutSuffix(s, suf.suffix); ok {
			numStr = trimmed
			unit = suf.mult
			break
		}
	}
	if numStr == "" {
		return 0, fmt.Errorf("invalid memory limit %q", raw)
	}
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid memory limit %q", raw)
	}
	if n > math.MaxInt64/unit {
		return 0, fmt.Errorf("memory limit overflow %q", raw)
	}
	return n * unit, nil
}
