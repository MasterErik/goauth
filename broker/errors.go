package broker

import "errors"

// Доменные sentinel-ошибки брокера. Наружу отдаются generic-тексты;
// детали (причины) — только в лог вызывающей стороны.
var (
	// ErrInvalidCredentials — неверный email/пароль или несуществующий
	// пользователь: наружу один generic-ответ (prelude, этап 4 Login).
	ErrInvalidCredentials = errors.New("broker: invalid credentials")
	// ErrInvalidTelegramAuth — подпись Telegram невалидна или auth_date
	// вне окна свежести.
	ErrInvalidTelegramAuth = errors.New("broker: invalid telegram authorization")
	// ErrTelegramDisabled — бот-токен не сконфигурирован, модуль выключен.
	ErrTelegramDisabled = errors.New("broker: telegram login disabled")
)
