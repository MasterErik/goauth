// Package broker — бизнес-логика авторизации поверх store-интерфейсов:
// регистрация, подтверждение email, логин, refresh с grace/rotation,
// сброс и смена пароля, TOTP-шаги. Публичный пакет; контракт —
// .hermes/plans/goauth/prelude.md (VERSION 1). Реализация — этап 4.
package broker
