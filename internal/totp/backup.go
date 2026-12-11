package totp

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strings"
)

// Backup codes: 8 одноразовых кодов вида XXXXX-XXXXX из однозначного
// алфавита (без 0/O/1/I/L, чтобы не путать при ручном вводе).
// В БД лежат только SHA-256 хэши нормализованной формы (store.HashToken
// от нормализованного кода); открытые коды возвращаются один раз.
const (
	backupCodeGroups   = 2
	backupCodeGroupLen = 5
	backupCodePlainLen = backupCodeGroups*backupCodeGroupLen + 1 // с '-'
	maxBackupCodeCount = 32
	backupCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // 32 unambiguous символа
)

// NormalizeBackupCode приводит код к каноничной форме: верхний регистр,
// без дефисов и пробелов. Это вход для BackupCodeHash.
func NormalizeBackupCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	code = strings.ReplaceAll(code, "-", "")
	code = strings.ReplaceAll(code, " ", "")
	return code
}

// IsBackupCodeShape — грубая проверка формы резервного кода (10 символов
// алфавита после нормализации); отличает резервный код от 6-цифрового TOTP.
func IsBackupCodeShape(code string) bool {
	n := NormalizeBackupCode(code)
	if len(n) != backupCodeGroups*backupCodeGroupLen {
		return false
	}
	for _, r := range n {
		if !strings.ContainsRune(backupCodeAlphabet, r) {
			return false
		}
	}
	return true
}

// BackupCodeHash — хэш для хранения/погашения: SHA-256 нормализованного кода,
// байт-в-байт равен store.HashToken(NormalizeBackupCode(code)).
func BackupCodeHash(code string) []byte {
	sum := sha256.Sum256([]byte(NormalizeBackupCode(code)))
	return sum[:]
}

// GenerateBackupCodes генерирует count резервных кодов: открытые значения
// (один показ пользователю) и их хэши для вставки в totp_backup_codes.
// ВНИМАНИЕ: в фактических сигнатурах store (этап 2) нет метода вставки
// резервных кодов — только ConsumeBackupCode; вставка хэшей — ответственность
// broker/расширения store, сигнатуру здесь не изобретаем.
func GenerateBackupCodes(count int) (plain []string, hashes [][]byte, err error) {
	if count < 1 || count > maxBackupCodeCount {
		return nil, nil, fmt.Errorf("%w: count must be 1..%d", ErrInvalidBackup, maxBackupCodeCount)
	}
	seen := map[string]bool{}
	for len(plain) < count {
		code, err := randomBackupCode()
		if err != nil {
			return nil, nil, err
		}
		if seen[code] {
			continue
		}
		seen[code] = true
		plain = append(plain, code)
		hashes = append(hashes, BackupCodeHash(code))
	}
	return plain, hashes, nil
}

func randomBackupCode() (string, error) {
	raw := make([]byte, backupCodeGroups*backupCodeGroupLen)
	// rand.Read даёт равномерные байты; модуль по 32 (степень двойки) не смещает.
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("totp: backup code: %w", err)
	}
	var b strings.Builder
	for i, v := range raw {
		if i > 0 && i%backupCodeGroupLen == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(backupCodeAlphabet[int(v)%len(backupCodeAlphabet)])
	}
	return b.String(), nil
}
