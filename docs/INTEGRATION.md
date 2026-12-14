# Интеграция SSO-брокера (внешние провайдеры, сидирование, Dieza/OMR)

Гайд по подключению внешних OAuth2/OIDC-провайдеров через `broker`,
по сидированию федеративных идентичностей и по схеме интеграции с
Dieza/OMR. Поведение описано по фактическому коду (`cmd/server/config.go`,
`broker/oauth2.go`, `web/handlers.go`).

## Bootstrap и Telegram-политика

- Первый/bootstrap-провайдер, который может **создавать** аккаунты,
  обязан возвращать email и быть доверенным: OIDC-класс
  (Google / Yandex / GitHub) с `email_verified` и
  `TRUST_EMAIL_FOR_LINKING=true`.
- Telegram и другие идентичности без email **только входят в
  существующие аккаунты** (по уже существующей привязке
  `(provider, subject)`) и никогда их не создают: `broker` возвращает
  `ErrOAuthEmailRequired`, если новой привязки нет и email пуст.
- Линковка субъекта без email к существующему аккаунту — только
  ручная операция оператора: `INSERT` в `auth.federated_identities`
  или скрипт сидирования (см. ниже). Self-service endpoint для
  линковки в скоупе отсутствует.

## Провайдеры из окружения

`OAUTH_PROVIDER_IDS` — список id через запятую; порядок сохраняется
(им задаётся порядок кнопок/провайдеров). Для каждого id переменные
с префиксом `OAUTH_` + верхний регистр id (не-[a-z0-9] → `_`) + `_`:

| Переменная (суффикс) | Обязательна | Дефолт | Смысл |
|---|---|---|---|
| `CLIENT_ID` | да | — | client_id у upstream |
| `CLIENT_SECRET` | нет | пусто | публичный клиент: PKCE S256 без секрета |
| `ISSUER` | нет | пусто | непустой ⇒ OIDC-проверки (iss, aud, JWKS) |
| `AUTH_URL` | да | — | authorization endpoint upstream |
| `TOKEN_URL` | да | — | token endpoint upstream |
| `JWKS_URL` | нет | пусто | пусто ⇒ broker выводит из `ISSUER` |
| `USERINFO_URL` | нет | пусто | userinfo endpoint (не-OIDC или явный) |
| `REDIRECT_URL` | нет | `BASE_URL` + `/oauth/<id>/callback` | callback-URL |
| `SCOPES` | нет | `openid,profile,email` | через запятую |
| `OIDC` | нет | `ISSUER` непустой | принудительный вкл/выкл OIDC-режима |
| `TRUST_EMAIL_FOR_LINKING` | нет | `false` | доверие email для линковки (для id `facebook` игнорируется) |
| `SUBJECT_AS_SUB` | нет | `false` | sub нового аккаунта = subject upstream (`SubjectAsLocalSub` в broker) |

Пример:

```
export OAUTH_PROVIDER_IDS='google,yandex-ru'
export OAUTH_GOOGLE_CLIENT_ID='...'
export OAUTH_GOOGLE_AUTH_URL='https://accounts.google.com/o/oauth2/v2/auth'
export OAUTH_GOOGLE_TOKEN_URL='https://oauth2.googleapis.com/token'
export OAUTH_GOOGLE_ISSUER='https://accounts.google.com'
export OAUTH_GOOGLE_TRUST_EMAIL_FOR_LINKING=true
```

Недостающие обязательные переменные собираются в одну fail-fast
ошибку конфигурации при старте.

## Сидирование федеративных идентичностей

Двухшаговая процедура через `scripts/seed-sso.sql` (psql-скрипт):

1. Экспорт из БД-источника в локальный CSV `sso_user.csv` через `\copy`
   (`(SELECT sub, email_normalized FROM auth.users WHERE deleted_at IS NULL AND sub IS NOT NULL) TO 'sso_user.csv' WITH (FORMAT csv)`)
   и загрузка во временную таблицу `TEMP TABLE sso_user (subject text, email text)`.
2. Вставка одной транзакцией в `auth.users` (`sub = subject`,
   `email_verified = false`, `password_hash = NULL`, `ON CONFLICT (sub) DO NOTHING`)
   и затем в `auth.federated_identities` (`(user_id, provider, subject)`
   с `ON CONFLICT (provider, subject) DO NOTHING`; `provider` задаётся
   psql-переменной `:provider`).

Контроль результата — встречные запросы количества вставленных и
пропущенных строк (inserted vs skipped) после каждой партии.

## Схема Dieza/OMR

- Клиент `dieza-auth` зарегистрирован на sso (goauth OP) с audience
  `dieza-auth`; fosite кладёт audience в `id_token.aud`, goauth
  проверяет `aud == upstream client_id`.
- Обмен code-to-token — без секрета, PKCE S256 (публичный клиент).
- Access-токен goauth имеет `aud == issuer` (дефолт `oidc.Config.Audience`).
- Ожидания на стороне OMR (вне этого репозитория):
  `OMR_SSO_LEGACY_ISSUER` для приёма legacy-issuer'а; идентичность
  аккаунта — `account_identity('sso', sub)`.
