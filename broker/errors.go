package broker

import (
	"errors"
	"fmt"
)

// Доменные sentinel-ошибки брокера. Наружу (HTTP) отдаются generic-тексты;
// детали (причины) — только в лог вызывающей стороны. errors.Is работает
// по цепочке: большинство ошибок брокера обёрнуты вокруг этих sentinel-ов.
var (
	// ErrInvalidCredentials — неверный email/пароль или несуществующий
	// пользователь: наружу один generic-ответ (prelude, Login).
	ErrInvalidCredentials = errors.New("broker: invalid credentials")
	// ErrInvalidTelegramAuth — подпись Telegram невалидна или auth_date
	// вне окна свежести.
	ErrInvalidTelegramAuth = errors.New("broker: invalid telegram authorization")
	// ErrTelegramDisabled — бот-токен не сконфигурирован, модуль выключен.
	ErrTelegramDisabled = errors.New("broker: telegram login disabled")

	// ErrInvalidEmail — email не прошёл нормализацию/валидацию.
	ErrInvalidEmail = errors.New("broker: invalid email")
	// ErrEmailExists — активный пользователь с таким email уже есть.
	ErrEmailExists = errors.New("broker: email already exists")
	// ErrInvalidPassword — пароль отклонён политикой входа хешера
	// (пустой/сверх лимита длины).
	ErrInvalidPassword = errors.New("broker: invalid password")
	// ErrInvalidToken — одноразовый email-токен не найден/истёк/погашен.
	ErrInvalidToken = errors.New("broker: invalid token")
	// ErrInvalidRefresh — refresh-токен не найден/истёк/невалиден.
	ErrInvalidRefresh = errors.New("broker: invalid refresh token")
	// ErrTOTPInvalid — второй фактор не принят (код/бэкап-код неверны,
	// replay или lockout); наружу один generic-ответ.
	ErrTOTPInvalid = errors.New("broker: invalid totp code")
	// ErrTOTPAlreadyEnabled — TOTP уже включён для пользователя.
	ErrTOTPAlreadyEnabled = errors.New("broker: totp already enabled")
	// ErrTOTPNotEnabled — TOTP не включён для пользователя.
	ErrTOTPNotEnabled = errors.New("broker: totp not enabled")
	// ErrOAuthFailed — внешний OAuth2/OIDC флоу завершился неудачей
	// (обмен кода, userinfo, проверка id_token); причина — в цепочке.
	ErrOAuthFailed = errors.New("broker: oauth2 flow failed")
	// ErrOAuthStateInvalid — state-cookie отсутствует/повреждена/истекла
	// или state в callback не совпал (login-CSRF защита).
	ErrOAuthStateInvalid = errors.New("broker: oauth2 state invalid")
	// ErrOAuthLinkingDenied — строгая линковка запрещена: нельзя доверять
	// провайдеру или локальному аккаунту для привязки.
	ErrOAuthLinkingDenied = errors.New("broker: oauth2 linking denied")
	// ErrOAuthEmailRequired — провайдер не отдал email, а создание аккаунта
	// без email для него запрещено (AllowSignupWithoutEmail == false).
	ErrOAuthEmailRequired = errors.New("broker: oauth2 email required")
	// ErrFederatedStoreUnavailable — в конфиг не задан
	// FederatedIdentityStore: проверять/записывать линки негде.
	ErrFederatedStoreUnavailable = errors.New("broker: federated identity store not configured")
	// ErrInvalidConfig — конфигурация AuthService невалидна (fail-fast
	// в NewAuthService).
	ErrInvalidConfig = errors.New("broker: invalid config")
)

// LinkingDeniedError — структурированная ошибка отказа в федеративной
// линковке (без ПДн: только булевы флаги причины для диагностики в slog).
type LinkingDeniedError struct {
	LocalVerified    bool
	ProviderVerified bool
	Trusted          bool
}

func (e *LinkingDeniedError) Error() string {
	return fmt.Sprintf("%s: local_verified=%v provider_verified=%v trusted=%v",
		ErrOAuthLinkingDenied.Error(), e.LocalVerified, e.ProviderVerified, e.Trusted)
}

func (e *LinkingDeniedError) Unwrap() error { return ErrOAuthLinkingDenied }
