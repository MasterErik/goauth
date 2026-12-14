package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Конверт AES-GCM: version(1) | key_id_len(2, BE) | key_id | nonce | ct+tag.
// Формат «version|key_id|nonce|ct» в бинарной упаковке: разделитель `|`
// в доках — логический, бинарный заголовок однозначен при любом key_id.
// AAD привязывает шифртекст к строке/назначению: перенос в другую строку
// или колонку не расшифровывается.
const (
	envelopeVersion = 1
	envelopeKeyLen  = 32 // AES-256 субключ и минимальный мастер-ключ
	maxKeyIDLen     = 64
	gcmNonceSize    = 12 // стандартный nonce AES-GCM
)

// Назначения HKDF-субключей. Разные info => разные ключи из одного мастер-ключа.
const (
	PurposeTOTP        = "totp"
	PurposeSigningKey  = "signing-key"
	PurposeStateCookie = "state-cookie"
)

// Sentinel-ошибки конверта и keyring.
var (
	// ErrInvalidKeyring — keyring невалиден (нет активного ключа, короткие ключи).
	ErrInvalidKeyring = errors.New("crypto: invalid keyring")
	// ErrUnknownKeyID — конверт ссылается на отсутствующий в keyring ключ.
	ErrUnknownKeyID = errors.New("crypto: unknown key id")
	// ErrInvalidEnvelope — конверт обрезан или с неверной версией.
	ErrInvalidEnvelope = errors.New("crypto: invalid envelope")
	// ErrDecrypt — расшифровка не удалась (подмена, неверный AAD или ключ).
	ErrDecrypt = errors.New("crypto: decrypt failed")
	// ErrInvalidAAD — AAD собран из пустых/недопустимых частей.
	ErrInvalidAAD = errors.New("crypto: invalid AAD")
)

// AAD — дополнительные аутентифицированные данные конверта (строка).
// Собирайте конструкторами NewRowAAD / NewPurposeAAD, не вручную.
type AAD string

// NewRowAAD — AAD строки таблицы: "таблица|колонка|id"
// (например, NewRowAAD("users", "totp_secret_enc", 42)).
func NewRowAAD(table, column string, id int64) (AAD, error) {
	if table == "" || column == "" || strings.ContainsAny(table+column, "|\x00") {
		return "", fmt.Errorf("%w: table and column must be non-empty without '|'", ErrInvalidAAD)
	}
	return AAD(fmt.Sprintf("%s|%s|%d", table, column, id)), nil
}

// NewPurposeAAD — AAD назначения без строки (state-cookie, pkce):
// "purpose:<назначение>".
func NewPurposeAAD(purpose string) (AAD, error) {
	if purpose == "" || strings.ContainsAny(purpose, "|\x00") {
		return "", fmt.Errorf("%w: purpose must be non-empty without '|'", ErrInvalidAAD)
	}
	return AAD("purpose:" + purpose), nil
}

// Bytes возвращает AAD для GCM.
func (a AAD) Bytes() []byte { return []byte(a) }

// Keyring — набор мастер-ключей APP_MASTER_KEY по key_id и активный key_id.
// Шифрование всегда активным ключом; расшифровка — ключом из заголовка
// конверта, поэтому ротация = новый key_id без миграции данных.
type Keyring struct {
	keys   map[string][]byte
	active string
}

// NewKeyring проверяет keyring: ключи непустые (>=32 байт), key_id без
// separators, активный ключ присутствует. Копии байтов ключей изолируют
// keyring от мутаций вызывающего кода.
func NewKeyring(keys map[string][]byte, activeID string) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no keys", ErrInvalidKeyring)
	}
	copied := make(map[string][]byte, len(keys))
	for id, key := range keys {
		if err := validateKeyID(id); err != nil {
			return nil, err
		}
		if len(key) < envelopeKeyLen {
			return nil, fmt.Errorf("%w: key %q shorter than %d bytes", ErrInvalidKeyring, id, envelopeKeyLen)
		}
		copied[id] = append([]byte(nil), key...)
	}
	if _, ok := copied[activeID]; !ok {
		return nil, fmt.Errorf("%w: active key %q not found", ErrInvalidKeyring, activeID)
	}
	return &Keyring{keys: copied, active: activeID}, nil
}

func validateKeyID(id string) error {
	if id == "" || len(id) > maxKeyIDLen || strings.ContainsAny(id, "|\x00/\\") {
		return fmt.Errorf("%w: bad key id %q", ErrInvalidKeyring, id)
	}
	for _, r := range id {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%w: bad key id %q", ErrInvalidKeyring, id)
		}
	}
	return nil
}

// ActiveKeyID возвращает активный key_id.
func (k *Keyring) ActiveKeyID() string { return k.active }

// DeriveKey выводит HKDF-субключ назначения для конкретного key_id.
// Разделение назначений — info = "github.com/mastererik/goauth/<purpose>".
func (k *Keyring) DeriveKey(purpose, keyID string) ([]byte, error) {
	master, ok := k.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKeyID, keyID)
	}
	if purpose == "" {
		return nil, fmt.Errorf("%w: empty purpose", ErrInvalidKeyring)
	}
	sub, err := hkdf.Key(sha256.New, master, nil, "github.com/mastererik/goauth/"+purpose, envelopeKeyLen)
	if err != nil {
		return nil, fmt.Errorf("crypto: derive key: %w", err)
	}
	return sub, nil
}

func (k *Keyring) gcmFor(purpose, keyID string) (cipher.AEAD, error) {
	sub, err := k.DeriveKey(purpose, keyID)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(sub)
	if err != nil {
		return nil, fmt.Errorf("crypto: new cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: new gcm: %w", err)
	}
	return gcm, nil
}

// Encrypt шифрует plaintext активным ключом под назначением purpose и AAD.
func (k *Keyring) Encrypt(purpose string, aad AAD, plaintext []byte) ([]byte, error) {
	gcm, err := k.gcmFor(purpose, k.active)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypto: encrypt: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad.Bytes())

	out := make([]byte, 0, 1+2+len(k.active)+len(nonce)+len(ct))
	out = append(out, envelopeVersion)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(k.active)))
	out = append(out, lenBuf[:]...)
	out = append(out, k.active...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// Decrypt расшифровывает конверт: ключ берётся из его заголовка,
// неверные purpose/AAD/ключ дают ErrDecrypt.
func (k *Keyring) Decrypt(purpose string, aad AAD, envelope []byte) ([]byte, error) {
	if len(envelope) < 3 {
		return nil, fmt.Errorf("%w: too short", ErrInvalidEnvelope)
	}
	if envelope[0] != envelopeVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidEnvelope, envelope[0])
	}
	keyIDLen := int(binary.BigEndian.Uint16(envelope[1:3]))
	headerLen := 3 + keyIDLen
	if keyIDLen == 0 || len(envelope) < headerLen+gcmNonceSize {
		return nil, fmt.Errorf("%w: truncated", ErrInvalidEnvelope)
	}
	keyID := string(envelope[3:headerLen])
	gcm, err := k.gcmFor(purpose, keyID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecrypt, err)
	}
	if gcm.NonceSize() != gcmNonceSize {
		return nil, fmt.Errorf("%w: unexpected nonce size", ErrInvalidEnvelope)
	}
	nonce := envelope[headerLen : headerLen+gcmNonceSize]
	ct := envelope[headerLen+gcmNonceSize:]
	pt, err := gcm.Open(nil, nonce, ct, aad.Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecrypt, err)
	}
	return pt, nil
}
