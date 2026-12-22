package broker

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// Mailer — отправка писем со ссылками действий. Библиотека SMTP не тянет:
// реализацию (SMTP/API) поставляет вызывающее приложение (этап 6).
// actionURL собирается брокером из Config.BaseURL и готового пути с
// одноразовым токеном в query; токен в URL — секрет, в логи не пишется.
type Mailer interface {
	SendEmailConfirmation(ctx context.Context, to, actionURL string) error
	SendPasswordReset(ctx context.Context, to, actionURL string) error
}

// Пути писем (относительно Config.BaseURL). Роутинг HTTP — web (этап 6).
const (
	ConfirmEmailPath  = "/confirm-email"
	PasswordResetPath = "/password-reset/confirm"
)

// actionURL строит абсолютную ссылку письма: BaseURL + path?token=...
func (s *AuthService) actionURL(path, token string) string {
	base := strings.TrimRight(s.cfg.BaseURL, "/")
	// BaseURL уже валидирован конструктором (абсолютный http/https без query).
	return base + path + "?token=" + url.QueryEscape(token)
}

// sendConfirmation выпускает токен подтверждения и шлёт письмо.
func (s *AuthService) sendConfirmation(ctx context.Context, userID int64, to string) error {
	token, err := s.cfg.EmailTokens.Issue(ctx, userID, kindConfirm)
	if err != nil {
		return fmt.Errorf("broker: issue confirmation token: %w", err)
	}
	if err := s.cfg.Mailer.SendEmailConfirmation(ctx, to, s.actionURL(ConfirmEmailPath, token)); err != nil {
		return fmt.Errorf("broker: send confirmation email: %w", err)
	}
	return nil
}

// sendPasswordReset выпускает токен сброса и шлёт письмо.
func (s *AuthService) sendPasswordReset(ctx context.Context, userID int64, to string) error {
	token, err := s.cfg.EmailTokens.Issue(ctx, userID, kindReset)
	if err != nil {
		return fmt.Errorf("broker: issue reset token: %w", err)
	}
	if err := s.cfg.Mailer.SendPasswordReset(ctx, to, s.actionURL(PasswordResetPath, token)); err != nil {
		return fmt.Errorf("broker: send password reset email: %w", err)
	}
	return nil
}
