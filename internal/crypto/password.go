package crypto

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// PHC-формат argon2id: $argon2id$v=19$m=<KiB>,t=<iter>,p=<par>$<salt>$<hash>.
// Параметры лежат внутри строки, поэтому проверка не зависит от текущих
// параметров хешера, а устаревшие строки распознаются через NeedsRehash.
const (
	phcAlgorithm = "argon2id"
	phcVersion   = 19

	defaultSaltLen = 16
	defaultKeyLen  = 32

	// maxPasswordLen — жёсткий лимит входа до хеширования: без него
	// атакующий увеличивает стоимость argon2id размером входа.
	maxPasswordLen = 256

	// MaxArgonMemoryKiB — верхний предел памяти argon2id (1 GiB в KiB)
	// для защиты от OOM-DoS через повреждённую PHC-строку.
	MaxArgonMemoryKiB = 1 << 20
	// MaxArgonIterations — верхний предел итераций argon2id.
	MaxArgonIterations = 64
)

// Sentinel-ошибки хешера паролей.
var (
	// ErrPasswordTooLong — пароль длиннее maxPasswordLen байт.
	ErrPasswordTooLong = errors.New("crypto: password exceeds length limit")
	// ErrEmptyPassword — пустой пароль отклонён до хеширования.
	ErrEmptyPassword = errors.New("crypto: password is empty")
	// ErrInvalidPasswordHash — строка не является валидным PHC argon2id.
	ErrInvalidPasswordHash = errors.New("crypto: invalid password hash")
	// ErrInvalidPasswordParams — параметры argon2id вне допустимых диапазонов.
	ErrInvalidPasswordParams = errors.New("crypto: invalid argon2id parameters")
)

// PasswordParams — параметры argon2id. Memory — в кибибайтах (как в PHC `m`).
type PasswordParams struct {
	Memory      uint32 // m, KiB
	Iterations  uint32 // t
	Parallelism uint8  // p
	SaltLen     int    // байт случайной соли на хеш
	KeyLen      int    // байт выводимого ключа
}

// DefaultPasswordParams — OWASP-рекомендация второго профиля
// (m=19456 KiB, t=2, p=1): ~19 МБ на вычисление, укладывается в
// бюджет памяти этапа при семафоре cap=2.
func DefaultPasswordParams() PasswordParams {
	return PasswordParams{
		Memory:      19456,
		Iterations:  2,
		Parallelism: 1,
		SaltLen:     defaultSaltLen,
		KeyLen:      defaultKeyLen,
	}
}

func (p PasswordParams) validate() error {
	if err := p.validateCore(); err != nil {
		return err
	}
	if p.SaltLen < 8 {
		return fmt.Errorf("%w: salt length must be >= 8 bytes", ErrInvalidPasswordParams)
	}
	if p.KeyLen < 16 {
		return fmt.Errorf("%w: key length must be >= 16 bytes", ErrInvalidPasswordParams)
	}
	return nil
}

// validateCore проверяет только m/t/p (для PHC-парсинга, где длины соли/ключа
// известны позже и проверяются по фактическим байтам).
func (p PasswordParams) validateCore() error {
	if p.Iterations < 1 || p.Iterations > MaxArgonIterations {
		return fmt.Errorf("%w: iterations must be in [1, %d]", ErrInvalidPasswordParams, MaxArgonIterations)
	}
	if p.Parallelism < 1 {
		return fmt.Errorf("%w: parallelism must be >= 1", ErrInvalidPasswordParams)
	}
	// argon2 требует m >= 8*p (на каждый поток минимум 8 блоков по 1 KiB);
	// проверка здесь даёт доменную ошибку вместо паники из x/crypto.
	if p.Memory < 8*uint32(p.Parallelism) || p.Memory > MaxArgonMemoryKiB {
		return fmt.Errorf("%w: memory must be in [8*parallelism, %d] KiB", ErrInvalidPasswordParams, MaxArgonMemoryKiB)
	}
	return nil
}

// PasswordHasher хеширует и проверяет пароли. Argon2id-вычисления
// ограничены канальным семафором: пик памяти равен cap × m, ожидание
// прерывается отменой контекста. Воркеров и горутин не создаёт.
type PasswordHasher struct {
	params PasswordParams
	sem    chan struct{}
	// hook (только тесты, white-box) вызывается с +1 после захвата
	// семафора и -1 перед освобождением, чтобы измерить параллелизм.
	hook func(delta int)
}

// NewPasswordHasher создаёт хешер. semaphoreCap — максимум одновременных
// вычислений argon2id (дефолт потребителей — 2).
func NewPasswordHasher(params PasswordParams, semaphoreCap int) (*PasswordHasher, error) {
	if semaphoreCap < 1 {
		return nil, fmt.Errorf("%w: semaphore capacity must be >= 1", ErrInvalidPasswordParams)
	}
	if err := params.validate(); err != nil {
		return nil, err
	}
	return &PasswordHasher{params: params, sem: make(chan struct{}, semaphoreCap)}, nil
}

// Params возвращает параметры хешера.
func (h *PasswordHasher) Params() PasswordParams { return h.params }

// acquire занимает слот семафора или завершается по ctx.Done().
func (h *PasswordHasher) acquire(ctx context.Context) (func(), error) {
	// Предварительная проверка: иначе при свободном слоте select может
	// выбрать готовый канал вместо уже отменённого контекста.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case h.sem <- struct{}{}:
		if h.hook != nil {
			h.hook(+1)
		}
		return func() {
			if h.hook != nil {
				h.hook(-1)
			}
			<-h.sem
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func checkPasswordLen(password string) error {
	if len(password) == 0 {
		return ErrEmptyPassword
	}
	if len(password) > maxPasswordLen {
		return ErrPasswordTooLong
	}
	return nil
}

// Hash вычисляет PHC-строку для пароля со случайной солью.
func (h *PasswordHasher) Hash(ctx context.Context, password string) (string, error) {
	if err := checkPasswordLen(password); err != nil {
		return "", err
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return "", fmt.Errorf("crypto: hash password: %w", err)
	}
	defer release()

	salt := make([]byte, h.params.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("crypto: hash password: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, h.params.Iterations, h.params.Memory, h.params.Parallelism, uint32(h.params.KeyLen))
	return encodePHC(h.params, salt, key), nil
}

// ParsedPasswordHash — разобранная PHC-строка.
type ParsedPasswordHash struct {
	Params PasswordParams
	Salt   []byte
	Key    []byte
}

// ParsePasswordHash строго разбирает PHC-строку argon2id.
func ParsePasswordHash(phc string) (ParsedPasswordHash, error) {
	parts := strings.Split(phc, "$")
	// Формат: ["", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash]
	if len(parts) != 6 || parts[0] != "" || parts[1] != phcAlgorithm {
		return ParsedPasswordHash{}, fmt.Errorf("%w: wrong format", ErrInvalidPasswordHash)
	}
	version, err := parsePHCInt(parts[2], "v")
	if err != nil || version != phcVersion {
		return ParsedPasswordHash{}, fmt.Errorf("%w: unsupported version", ErrInvalidPasswordHash)
	}
	params, err := parsePHCParams(parts[3])
	if err != nil {
		return ParsedPasswordHash{}, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return ParsedPasswordHash{}, fmt.Errorf("%w: bad salt", ErrInvalidPasswordHash)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 {
		return ParsedPasswordHash{}, fmt.Errorf("%w: bad hash", ErrInvalidPasswordHash)
	}
	params.SaltLen = len(salt)
	params.KeyLen = len(key)
	return ParsedPasswordHash{Params: params, Salt: salt, Key: key}, nil
}

func parsePHCInt(field, name string) (int, error) {
	rest, ok := strings.CutPrefix(field, name+"=")
	if !ok {
		return 0, fmt.Errorf("%w: missing %s", ErrInvalidPasswordHash, name)
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0, fmt.Errorf("%w: bad %s", ErrInvalidPasswordHash, name)
	}
	return n, nil
}

func parsePHCParams(field string) (PasswordParams, error) {
	var p PasswordParams
	seen := map[string]bool{}
	for _, item := range strings.Split(field, ",") {
		name, rest, ok := strings.Cut(item, "=")
		if !ok || seen[name] {
			return PasswordParams{}, fmt.Errorf("%w: bad params", ErrInvalidPasswordHash)
		}
		seen[name] = true
		n, err := strconv.Atoi(rest)
		if err != nil || n < 0 {
			return PasswordParams{}, fmt.Errorf("%w: bad params", ErrInvalidPasswordHash)
		}
		switch name {
		case "m":
			if n < 1 || n > MaxArgonMemoryKiB {
				return PasswordParams{}, fmt.Errorf("%w: bad params", ErrInvalidPasswordHash)
			}
			p.Memory = uint32(n)
		case "t":
			if n < 1 || n > MaxArgonIterations {
				return PasswordParams{}, fmt.Errorf("%w: bad params", ErrInvalidPasswordHash)
			}
			p.Iterations = uint32(n)
		case "p":
			if n < 1 || n > 255 {
				return PasswordParams{}, fmt.Errorf("%w: bad params", ErrInvalidPasswordHash)
			}
			p.Parallelism = uint8(n)
		default:
			return PasswordParams{}, fmt.Errorf("%w: unknown param %q", ErrInvalidPasswordHash, name)
		}
	}
	if !seen["m"] || !seen["t"] || !seen["p"] {
		return PasswordParams{}, fmt.Errorf("%w: missing params", ErrInvalidPasswordHash)
	}
	if err := p.validateCore(); err != nil {
		return PasswordParams{}, fmt.Errorf("%w: %w", ErrInvalidPasswordHash, ErrInvalidPasswordParams)
	}
	return p, nil
}

func encodePHC(p PasswordParams, salt, key []byte) string {
	return fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		phcAlgorithm, phcVersion, p.Memory, p.Iterations, p.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

// Verify проверяет пароль против PHC-строки (параметры берутся из строки).
// Неверный пароль — (false, nil): вызывающая сторона отдаёт наружу один
// generic-error, не различая причины.
func (h *PasswordHasher) Verify(ctx context.Context, phc, password string) (bool, error) {
	if err := checkPasswordLen(password); err != nil {
		return false, err
	}
	parsed, err := ParsePasswordHash(phc)
	if err != nil {
		return false, err
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return false, fmt.Errorf("crypto: verify password: %w", err)
	}
	defer release()
	return h.verifyParsed(parsed, password), nil
}

func (h *PasswordHasher) verifyParsed(parsed ParsedPasswordHash, password string) bool {
	candidate := argon2.IDKey([]byte(password), parsed.Salt, parsed.Params.Iterations, parsed.Params.Memory, parsed.Params.Parallelism, uint32(len(parsed.Key)))
	return subtle.ConstantTimeCompare(candidate, parsed.Key) == 1
}

// NeedsRehash сообщает, устарели ли параметры PHC-строки относительно
// текущих параметров хешера. Невалидная строка трактуется как устаревшая.
func (h *PasswordHasher) NeedsRehash(phc string) bool {
	parsed, err := ParsePasswordHash(phc)
	if err != nil {
		return true
	}
	return parsed.Params.Memory != h.params.Memory ||
		parsed.Params.Iterations != h.params.Iterations ||
		parsed.Params.Parallelism != h.params.Parallelism ||
		parsed.Params.KeyLen != h.params.KeyLen
}

// VerifyWithRehash проверяет пароль и, если параметры устарели, возвращает
// свежую PHC-строку с текущими параметрами (newPHC пуста, если rehash не нужен).
func (h *PasswordHasher) VerifyWithRehash(ctx context.Context, phc, password string) (ok bool, newPHC string, err error) {
	ok, err = h.Verify(ctx, phc, password)
	if err != nil || !ok || !h.NeedsRehash(phc) {
		return ok, "", err
	}
	newPHC, err = h.Hash(ctx, password)
	if err != nil {
		return false, "", err
	}
	return true, newPHC, nil
}

// DummyPHC возвращает фиктивную PHC-строку с текущими параметрами хешера:
// verify против неё выполняет ту же работу argon2id, что и против настоящего
// хэша, — защита от тайминг-энумерации для несуществующего пользователя.
func (h *PasswordHasher) DummyPHC() string {
	salt := make([]byte, h.params.SaltLen)
	key := make([]byte, h.params.KeyLen)
	return encodePHC(h.params, salt, key)
}

// VerifyDummy выполняет dummy-verify: результат всегда (false, nil) при
// допустимом входе — неотличим от неверного пароля у существующего юзера.
func (h *PasswordHasher) VerifyDummy(ctx context.Context, password string) (bool, error) {
	return h.Verify(ctx, h.DummyPHC(), password)
}
