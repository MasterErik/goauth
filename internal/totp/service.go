package totp

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mastererik/goauth/store"
)

// BackupCodeStore — потребительский интерфейс резервных кодов: ровно та же
// сигнатура, что store.EphemeralStore.ConsumeBackupCode (store/store.go).
// Объявлен у потребителя по AGENTS.md; *store/postgres.DB удовлетворяет обоим.
type BackupCodeStore interface {
	ConsumeBackupCode(ctx context.Context, userID int64, codeHash []byte) error // одноразово; ErrNotFound
}

// Service оркестрирует TOTP поверх фактических сигнатур store.TotpStore.
// Секрет передаётся открытым текстом: шифрование конвертом
// (internal/crypto, AAD users|totp_secret_enc|<id>) — ответственность broker,
// который до проверки расшифровывает User.TotpSecretEnc.
type Service struct {
	store  store.TotpStore
	backup BackupCodeStore
	policy Policy
	// now — источник времени (тесты подставляют фиксированное).
	now func() time.Time
}

// NewService создаёт сервис. backup может быть nil, если резервные коды
// не используются (VerifyOrBackupCode тогда ведёт себя как VerifyCode).
func NewService(s store.TotpStore, backup BackupCodeStore, policy Policy) (*Service, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil store", ErrInvalidPolicy)
	}
	if err := policy.validate(); err != nil {
		return nil, err
	}
	return &Service{store: s, backup: backup, policy: policy, now: time.Now}, nil
}

// Policy возвращает политику сервиса.
func (s *Service) Policy() Policy { return s.policy }

func (s *Service) checkLocked(ctx context.Context, u store.User, now time.Time) error {
	if StateFromUser(u).Locked(now) {
		return ErrLocked
	}
	return nil
}

// registerFailure атомарно учитывает неудачу; возвращает ErrLocked,
// если эта неудача достигла лимита.
func (s *Service) registerFailure(ctx context.Context, userID int64) error {
	locked, err := s.store.RegisterTOTPFailure(ctx, userID, s.policy.MaxFailedAttempts, s.policy.Lockout)
	if err != nil {
		return fmt.Errorf("totp: register failure: %w", err)
	}
	if locked {
		return ErrLocked
	}
	return ErrInvalidCode
}

// succeed продвигает anti-replay шаг и сбрасывает счётчик неудач.
func (s *Service) succeed(ctx context.Context, userID int64, timestep int64) error {
	if err := s.store.UpdateTOTPLastTimestep(ctx, userID, timestep); err != nil {
		if errors.Is(err, store.ErrTOTPReplay) {
			return ErrReplay
		}
		return fmt.Errorf("totp: update timestep: %w", err)
	}
	if err := s.store.ClearTOTPFailures(ctx, userID); err != nil {
		return fmt.Errorf("totp: clear failures: %w", err)
	}
	return nil
}

// VerifyCode проверяет включённый TOTP для логина.
// Порядок: enabled -> secret -> lockout -> match -> anti-replay (снимок +
// атомарный UpdateTOTPLastTimestep) -> сброс неудач.
// Replay неудачей не считается (легитимный юзер не блокируется), но
// код не принимается.
func (s *Service) VerifyCode(ctx context.Context, u store.User, secretPlain, code string) error {
	return s.verifyCode(ctx, u, secretPlain, code, s.now())
}

// VerifyCodeAt — VerifyCode с явным временем (тесты, broker с инъекцией часов).
func (s *Service) VerifyCodeAt(ctx context.Context, u store.User, secretPlain, code string, now time.Time) error {
	return s.verifyCode(ctx, u, secretPlain, code, now)
}

func (s *Service) verifyCode(ctx context.Context, u store.User, secretPlain, code string, now time.Time) error {
	if !u.TotpEnabled {
		return ErrNotEnabled
	}
	if secretPlain == "" {
		return ErrNoSecret
	}
	if err := s.checkLocked(ctx, u, now); err != nil {
		return err
	}
	timestep, ok := Match(secretPlain, code, now)
	if !ok {
		return s.registerFailure(ctx, u.ID)
	}
	if timestep <= u.TotpLastTimestep {
		return ErrReplay
	}
	return s.succeed(ctx, u.ID, timestep)
}

// ConfirmEnrollment активирует pending-секрет подтверждающим кодом:
// TOTP включается (EnableTOTP) только после валидного кода, который
// одновременно продвигает last_timestep (код нельзя переиспользовать
// для входа). Pending — это TotpEnabled=false при заданном секрете;
// до подтверждения VerifyCode отклоняет такой секрет (ErrNotEnabled).
func (s *Service) ConfirmEnrollment(ctx context.Context, u store.User, secretPlain, code string) error {
	return s.confirmEnrollment(ctx, u, secretPlain, code, s.now())
}

// ConfirmEnrollmentAt — ConfirmEnrollment с явным временем.
func (s *Service) ConfirmEnrollmentAt(ctx context.Context, u store.User, secretPlain, code string, now time.Time) error {
	return s.confirmEnrollment(ctx, u, secretPlain, code, now)
}

func (s *Service) confirmEnrollment(ctx context.Context, u store.User, secretPlain, code string, now time.Time) error {
	if u.TotpEnabled {
		return ErrAlreadyEnabled
	}
	if secretPlain == "" {
		return ErrNoSecret
	}
	if err := s.checkLocked(ctx, u, now); err != nil {
		return err
	}
	timestep, ok := Match(secretPlain, code, now)
	if !ok {
		return s.registerFailure(ctx, u.ID)
	}
	if timestep <= u.TotpLastTimestep {
		return ErrReplay
	}
	if err := s.store.UpdateTOTPLastTimestep(ctx, u.ID, timestep); err != nil {
		if errors.Is(err, store.ErrTOTPReplay) {
			return ErrReplay
		}
		return fmt.Errorf("totp: update timestep: %w", err)
	}
	if err := s.store.EnableTOTP(ctx, u.ID); err != nil {
		return fmt.Errorf("totp: enable: %w", err)
	}
	if err := s.store.ClearTOTPFailures(ctx, u.ID); err != nil {
		return fmt.Errorf("totp: clear failures: %w", err)
	}
	return nil
}

// VerifyOrBackupCode принимает TOTP-код или резервный код.
// Сначала TOTP (если включён): совпадение шага обрабатывается как обычно
// (включая replay). Иначе — резервный код: одноразовое атомарное погашение
// ConsumeBackupCode по хэшу; успех сбрасывает неудачи. Полный провал
// учитывается один раз как неудача TOTP (без двойного инкремента).
func (s *Service) VerifyOrBackupCode(ctx context.Context, u store.User, secretPlain, code string) error {
	return s.verifyOrBackup(ctx, u, secretPlain, code, s.now())
}

// VerifyOrBackupCodeAt — VerifyOrBackupCode с явным временем.
func (s *Service) VerifyOrBackupCodeAt(ctx context.Context, u store.User, secretPlain, code string, now time.Time) error {
	return s.verifyOrBackup(ctx, u, secretPlain, code, now)
}

func (s *Service) verifyOrBackup(ctx context.Context, u store.User, secretPlain, code string, now time.Time) error {
	if !u.TotpEnabled {
		return ErrNotEnabled
	}
	if secretPlain == "" && s.backup == nil {
		return ErrNoSecret
	}
	if err := s.checkLocked(ctx, u, now); err != nil {
		return err
	}
	if secretPlain != "" {
		if timestep, ok := Match(secretPlain, code, now); ok {
			if timestep <= u.TotpLastTimestep {
				return ErrReplay
			}
			return s.succeed(ctx, u.ID, timestep)
		}
	}
	if s.backup != nil && IsBackupCodeShape(code) {
		err := s.backup.ConsumeBackupCode(ctx, u.ID, BackupCodeHash(code))
		if err == nil {
			if err := s.store.ClearTOTPFailures(ctx, u.ID); err != nil {
				return fmt.Errorf("totp: clear failures: %w", err)
			}
			return nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("totp: consume backup code: %w", err)
		}
	}
	return s.registerFailure(ctx, u.ID)
}
