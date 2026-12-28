package broker

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mastererik/goauth/internal/totp"
	"github.com/mastererik/goauth/store"
)

// Аккаунтные флоу: сброс пароля, смена пароля, TOTP-enrollment.
// Наружу — generic-ошибки (см. errors.go); детали только в цепочке.

// RequestPasswordReset всегда возвращает nil снаружи (prelude): неизвестный
// email, невалидный формат и даже сбой отправки неотличимы для вызывающего.
// Письмо уходит только существующему активному пользователю с email.
// Rate limiting — middleware этапа 6.
func (s *AuthService) RequestPasswordReset(ctx context.Context, email string) error {
	normalized, err := NormalizeEmail(email)
	if err != nil {
		return nil
	}
	user, err := s.cfg.Users.UserByEmail(ctx, normalized)
	if err != nil {
		return nil
	}
	// Ошибку отправки наружу не показываем (generic), но и не теряем молча
	// для вызывающего со стороны логов: вызывающий логирует факт запроса,
	// содержимое письма (токен) брокер не логирует никогда.
	_ = s.sendPasswordReset(ctx, user.ID, normalized)
	return nil
}

func (s *AuthService) passwordResetter() (store.PasswordResetter, bool) {
	if s.cfg.PasswordResetter != nil {
		return s.cfg.PasswordResetter, true
	}
	if r, ok := s.cfg.EmailTokens.(store.PasswordResetter); ok {
		return r, true
	}
	if r, ok := s.cfg.Users.(store.PasswordResetter); ok {
		return r, true
	}
	return nil, false
}

// ResetPassword по одноразовому токену: новый пароль, email_verified=true
// (контроль ящика доказан токеном), отзыв всех сессий/семей и pending-2FA.
// Новый пароль хешируется ДО погашения токена: невалидный пароль токен не сжигает.
func (s *AuthService) ResetPassword(ctx context.Context, token, newPassword string) error {
	if strings.TrimSpace(token) == "" {
		return ErrInvalidToken
	}
	if err := validateNewPassword(newPassword); err != nil {
		return err
	}
	phc, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		if cerr := ctxErr(err); cerr != nil {
			return fmt.Errorf("broker: reset password: %w", err)
		}
		return fmt.Errorf("%w: %w", ErrInvalidPassword, err)
	}
	if resetter, ok := s.passwordResetter(); ok {
		userID, err := resetter.ResetPassword(ctx, token, phc)
		if err != nil {
			if cerr := ctxErr(err); cerr != nil {
				return fmt.Errorf("broker: reset password: %w", err)
			}
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("%w: %w", ErrInvalidToken, err)
			}
			return fmt.Errorf("broker: reset password: %w", err)
		}
		s.purgeUserPending(userID)
		return nil
	}
	userID, err := s.cfg.EmailTokens.Consume(ctx, kindReset, token)
	if err != nil {
		if cerr := ctxErr(err); cerr != nil {
			return fmt.Errorf("broker: reset password: %w", err)
		}
		return fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if err := s.cfg.Users.UpdatePasswordHash(ctx, userID, phc); err != nil {
		return fmt.Errorf("broker: reset password: %w", err)
	}
	if err := s.cfg.Users.SetEmailVerified(ctx, userID); err != nil {
		return fmt.Errorf("broker: reset password: %w", err)
	}
	if err := s.revokeAll(ctx, userID); err != nil {
		return fmt.Errorf("broker: reset password: %w", err)
	}
	return nil
}

// ChangePassword для уже аутентифицированной сессии (principal = sub):
// текущий пароль обязателен, затем отзыв всех сессий/семей и свежая
// сессия+семья текущему устройству в LoginResult. Второй фактор не
// запрашивается: сессия уже прошла 2FA при логине.
func (s *AuthService) ChangePassword(ctx context.Context, sub, currentPassword, newPassword string) (LoginResult, error) {
	if strings.TrimSpace(sub) == "" {
		return LoginResult{}, ErrInvalidCredentials
	}
	u, err := s.cfg.Users.UserBySub(ctx, sub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			_, _ = s.hasher.VerifyDummy(ctx, currentPassword)
			return LoginResult{}, ErrInvalidCredentials
		}
		return LoginResult{}, fmt.Errorf("broker: change password: %w", err)
	}
	if u.PasswordHash == nil || *u.PasswordHash == "" {
		_, _ = s.hasher.VerifyDummy(ctx, currentPassword)
		return LoginResult{}, ErrInvalidCredentials
	}
	ok, err := s.hasher.Verify(ctx, *u.PasswordHash, currentPassword)
	if err != nil {
		if cerr := ctxErr(err); cerr != nil {
			return LoginResult{}, cerr
		}
		return LoginResult{}, ErrInvalidCredentials
	}
	if !ok {
		return LoginResult{}, ErrInvalidCredentials
	}
	if err := validateNewPassword(newPassword); err != nil {
		return LoginResult{}, err
	}
	phc, err := s.hasher.Hash(ctx, newPassword)
	if err != nil {
		if cerr := ctxErr(err); cerr != nil {
			return LoginResult{}, fmt.Errorf("broker: change password: %w", err)
		}
		return LoginResult{}, fmt.Errorf("%w: %w", ErrInvalidPassword, err)
	}
	if err := s.cfg.Users.UpdatePasswordHash(ctx, u.ID, phc); err != nil {
		return LoginResult{}, fmt.Errorf("broker: change password: %w", err)
	}
	if err := s.revokeAll(ctx, u.ID); err != nil {
		return LoginResult{}, fmt.Errorf("broker: change password: %w", err)
	}
	return s.finalizeLogin(ctx, authUserFromStore(u))
}

// --- TOTP enrollment -------------------------------------------------------

// TOTPEnrollment — pending-секрет для одноразового показа пользователю
// (otpauth URL рисует QR клиент). Секрет/URL в лог не пишутся никогда.
type TOTPEnrollment struct {
	Secret     string
	OTPAuthURL string
}

// BeginTOTPEnrollment генерирует pending-секрет, шифрует конвертом
// (AAD users|totp_secret_enc|<id>, purpose totp) и сохраняет как pending:
// TotpEnabled остаётся false до подтверждающего кода.
func (s *AuthService) BeginTOTPEnrollment(ctx context.Context, sub string) (TOTPEnrollment, error) {
	u, err := s.cfg.Users.UserBySub(ctx, sub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return TOTPEnrollment{}, ErrInvalidCredentials
		}
		return TOTPEnrollment{}, fmt.Errorf("broker: begin totp enrollment: %w", err)
	}
	if u.TotpEnabled {
		return TOTPEnrollment{}, ErrTOTPAlreadyEnabled
	}
	account := sub
	if u.EmailNormalized != nil && *u.EmailNormalized != "" {
		account = *u.EmailNormalized
	}
	secret, otpauthURL, err := totp.GenerateSecret(s.cfg.TOTPIssuer, account)
	if err != nil {
		return TOTPEnrollment{}, fmt.Errorf("broker: begin totp enrollment: %w", err)
	}
	enc, err := s.encryptTOTPSecret(u.ID, secret)
	if err != nil {
		return TOTPEnrollment{}, fmt.Errorf("broker: begin totp enrollment: %w", err)
	}
	if err := s.cfg.Totp.SetTOTPSecret(ctx, u.ID, enc); err != nil {
		return TOTPEnrollment{}, fmt.Errorf("broker: begin totp enrollment: %w", err)
	}
	return TOTPEnrollment{Secret: secret, OTPAuthURL: otpauthURL}, nil
}

// ConfirmTOTPEnrollment активирует pending-секрет подтверждающим кодом
// (internal/totp: код одновременно продвигает last_timestep), а затем
// генерирует и сохраняет хэши резервных кодов (SetBackupCodeHashes),
// возвращая открытые резервные коды один раз. Проверка кода выполняется
// ДО записи хэшей, чтобы неверный код не перезаписывал резервные коды.
func (s *AuthService) ConfirmTOTPEnrollment(ctx context.Context, sub, code string) ([]string, error) {
	u, err := s.cfg.Users.UserBySub(ctx, sub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("broker: confirm totp enrollment: %w", err)
	}
	if u.TotpEnabled {
		return nil, ErrTOTPAlreadyEnabled
	}
	secret, err := s.decryptTOTPSecret(u)
	if err != nil || secret == "" {
		if err == nil {
			err = fmt.Errorf("no pending secret")
		}
		return nil, fmt.Errorf("%w: %w", ErrTOTPInvalid, err)
	}
	if err := s.totpSvc.ConfirmEnrollmentAt(ctx, u, secret, code, s.now()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTOTPInvalid, err)
	}
	plain, hashes, err := totp.GenerateBackupCodes(totp.DefaultBackupCodeCount)
	if err != nil {
		return nil, fmt.Errorf("broker: confirm totp enrollment: %w", err)
	}
	if err := s.cfg.Totp.SetBackupCodeHashes(ctx, u.ID, hashes); err != nil {
		return nil, fmt.Errorf("broker: confirm totp enrollment: %w", err)
	}
	return plain, nil
}

func (s *AuthService) totpDisabler() (store.TOTPDisabler, bool) {
	if d, ok := s.cfg.Totp.(store.TOTPDisabler); ok {
		return d, true
	}
	if d, ok := s.cfg.Users.(store.TOTPDisabler); ok {
		return d, true
	}
	return nil, false
}

// DisableTOTP отключает TOTP пользователя после подтверждения текущим
// TOTP-кодом или резервным кодом, удаляет резервные коды и чистит pending-2FA.
func (s *AuthService) DisableTOTP(ctx context.Context, sub, code string) error {
	if strings.TrimSpace(sub) == "" {
		return ErrInvalidCredentials
	}
	u, err := s.cfg.Users.UserBySub(ctx, sub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrInvalidCredentials
		}
		return fmt.Errorf("broker: disable totp: %w", err)
	}
	if !u.TotpEnabled {
		return ErrTOTPNotEnabled
	}
	disabler, ok := s.totpDisabler()
	if !ok {
		return fmt.Errorf("broker: disable totp: store does not support TOTP disable")
	}
	if _, err := s.verifySecondFactor(ctx, sub, code); err != nil {
		return err
	}
	if err := disabler.DisableTOTP(ctx, u.ID); err != nil {
		return fmt.Errorf("broker: disable totp: %w", err)
	}
	s.purgeUserPending(u.ID)
	return nil
}

// RegenerateBackupCodes перевыпускает набор резервных кодов 2FA после
// подтверждения текущим TOTP-кодом (резервные коды для перевыпуска не
// принимаются, чтобы одним старым кодом нельзя было выпустить новый набор).
func (s *AuthService) RegenerateBackupCodes(ctx context.Context, sub, totpCode string) ([]string, error) {
	if strings.TrimSpace(sub) == "" {
		return nil, ErrInvalidCredentials
	}
	u, err := s.cfg.Users.UserBySub(ctx, sub)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("broker: regenerate backup codes: %w", err)
	}
	if !u.TotpEnabled {
		return nil, ErrTOTPNotEnabled
	}
	secret, err := s.decryptTOTPSecret(u)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTOTPInvalid, err)
	}
	if err := s.totpSvc.VerifyCodeAt(ctx, u, secret, totpCode, s.now()); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTOTPInvalid, err)
	}
	plain, hashes, err := totp.GenerateBackupCodes(totp.DefaultBackupCodeCount)
	if err != nil {
		return nil, fmt.Errorf("broker: regenerate backup codes: %w", err)
	}
	if err := s.cfg.Totp.SetBackupCodeHashes(ctx, u.ID, hashes); err != nil {
		return nil, fmt.Errorf("broker: regenerate backup codes: %w", err)
	}
	return plain, nil
}
