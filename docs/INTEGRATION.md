# Интеграция SSO-брокера (внешние провайдеры, сидирование, Dieza/OMR)

Гайд по подключению внешних OAuth2/OIDC-провайдеров через `broker`,
по сидированию федеративных идентичностей и по схеме интеграции с
Dieza/OMR. Поведение описано по фактическому коду (`cmd/server/config.go`,
`broker/oauth2.go`, `web/handlers.go`).

## Bootstrap и Telegram-политика

- Первый/bootstrap-провайдер, который может **создавать** аккаунты,
  обязан возвращать email и быть доверенным: OIDC-класс
  (Google / Yandex / GitHub) с `email_verified` и включением id
  провайдера в `OAUTH_TRUST_EMAIL_PROVIDER_IDS`.
- Telegram и другие идентичности без email **только входят в
  существующие аккаунты** (по уже существующей привязке
  `(provider, subject)`) и никогда их не создают: `broker` возвращает
  `ErrOAuthEmailRequired`, если новой привязки нет и email пуст.
- Линковка субъекта без email к существующему аккаунту — только
  ручная операция оператора: `INSERT` в `auth.federated_identities`
  или скрипт сидирования (см. ниже). Self-service endpoint для
  линковки в скоупе отсутствует.

## Разделение ответственности по доменам

Конфигурация строго разделяет три доменные зоны:

1. **Домен goauth (`BASE_URL` / `ISSUER`)**: единый публичный адрес
   самого сервера аутентификации (хост `ISSUER` и `BASE_URL` обязан
   совпадать, порт не учитывается). Callback-URL каждого внешнего
   провайдера вычисляется автоматически как
   `strings.TrimRight(BASE_URL, "/") + "/oauth/<id>/callback"` —
   отдельной переменной `OAUTH_<ID>_REDIRECT_URL` нет (если она осталась
   в старом окружении, `cmd/server` её игнорирует). Именно этот
   `<BASE_URL>/oauth/<id>/callback` регистрируется в консоли внешнего
   провайдера.
2. **Внешние провайдеры (upstream IdP)**: их собственные домены и
   учётные данные задаются per-provider переменными `OAUTH_<ID>_*`
   (`CLIENT_ID`, `CLIENT_SECRET`, `KIND`, `ISSUER`, endpoints).
3. **Домен RP-клиента** (например `dieza-omr`): независимое приложение
   на своём домене; его `redirect_uris` и `post_logout_redirect_uris`
   регистрируются в `auth.oauth_clients`, а сам RP общается только с
   `ISSUER` goauth и не знает о внешних IdP.

## Политики уровня goauth и провайдеры из окружения

`OAUTH_PROVIDER_IDS` — список id провайдеров через запятую; порядок
сохраняется (им задаётся порядок кнопок/провайдеров). Для каждого id
читаются переменные с префиксом `OAUTH_` + верхний регистр id
(не-`[A-Za-z0-9]` → `_`) + `_`. Разные id с одинаковым префиксом
(например `Google,google`) отклоняются при старте как коллизия.

Политики доверия и маппинга `sub` задаются **централизованно на уровне
goauth**, а не внутри префиксов провайдеров:

- `OAUTH_TRUST_EMAIL_PROVIDER_IDS` — список id провайдеров через
  запятую, для которых разрешена линковка по подтверждённому email
  (`TrustEmailForLinking=true`). Для провайдера с id `facebook`
  (независимо от регистра и пробелов) флаг в `broker` принудительно
  игнорируется.
- `OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS` — список id провайдеров через
  запятую, для новых аккаунтов которых локальный `sub` задаётся равным
  upstream `subject` (`SubjectAsLocalSub` в `broker`), а не случайным.

Обе политики проходят fail-fast проверку при старте: пустой элемент или
id, отсутствующий в `OAUTH_PROVIDER_IDS`, останавливает запуск сервера.

### Пресеты `OAUTH_<ID>_KIND` и OIDC Discovery

Переменная `OAUTH_<ID>_KIND` выбирает профиль дефолтных настроек
провайдера (`google`, `github`, `oidc`, `oauth2`). Если `KIND` не задан:

- для id `google` выбирается `google`;
- для id `github` выбирается `github`;
- иначе при непустом `OAUTH_<ID>_ISSUER` выбирается `oidc`, а при пустом — `oauth2`.

| `KIND` | Дефолтные endpoints / `ISSUER` | Дефолтные `SCOPES` | `OIDC` по дефолту |
|---|---|---|---|
| `google` | `ISSUER=https://accounts.google.com`, `AUTH_URL=https://accounts.google.com/o/oauth2/v2/auth`, `TOKEN_URL=https://oauth2.googleapis.com/token` | `openid,profile,email` | `true` |
| `github` | `AUTH_URL=https://github.com/login/oauth/authorize`, `TOKEN_URL=https://github.com/login/oauth/access_token`, `USERINFO_URL=https://api.github.com/user`, `EMAILS_URL=https://api.github.com/user/emails` | `read:user,user:email` | `false` |
| `oidc` | — (`ISSUER` обязателен) | `openid,profile,email` | `true` |
| `oauth2` | — | `openid,profile,email` | `ISSUER` непустой |

Любое поле пресета можно переопределить явной переменной `OAUTH_<ID>_*`
(например, указать `KIND=github` и корпоративные URL для GitHub
Enterprise). Все заданные URL (`ISSUER`, `AUTH_URL`, `TOKEN_URL`,
`JWKS_URL`, `USERINFO_URL`, `EMAILS_URL`) обязаны быть абсолютными
`http(s)` URL.

**OIDC Discovery:** если `OIDC=true`, задан `ISSUER`, но пуст
`AUTH_URL` или `TOKEN_URL`, `cmd/server` при старте (до инициализации
`broker.NewAuthService`) запрашивает
`<ISSUER>/.well-known/openid-configuration` (с таймаутом
`UPSTREAM_TIMEOUT` и лимитом тела 256 КиБ), проверяет точное совпадение
`doc.Issuer == p.Issuer` и валидность `http(s)` URL, после чего
заполняет только пустые `AUTH_URL`, `TOKEN_URL`, `JWKS_URL` и
`USERINFO_URL` (уже заданные в env значения не перезаписываются). Для
non-OIDC или при пустом `ISSUER` оба поля `AUTH_URL` и `TOKEN_URL`
обязательны в env.

### Таблица переменных провайдера `OAUTH_<ID>_*`

| Переменная (суффикс) | Обязательна | Дефолт | Смысл |
|---|---|---|---|
| `KIND` | нет | по id / `ISSUER` | пресет: `google`, `github`, `oidc`, `oauth2` |
| `CLIENT_ID` | да | — | `client_id` у upstream |
| `CLIENT_SECRET` | нет | пусто | пусто ⇒ публичный клиент (PKCE S256) |
| `ISSUER` | при `OIDC=true` | зависит от `KIND` | ожидаемый `iss` в `id_token` и база для OIDC Discovery |
| `AUTH_URL` | non-OIDC | зависит от `KIND` / discovery | authorization endpoint upstream |
| `TOKEN_URL` | non-OIDC | зависит от `KIND` / discovery | token endpoint upstream |
| `JWKS_URL` | нет | discovery или `ISSUER/.well-known/jwks.json` | JWKS endpoint для проверки подписи `id_token` |
| `USERINFO_URL` | plain OAuth2* | зависит от `KIND` / discovery | userinfo endpoint (обязателен в runtime для plain OAuth2; для OIDC — fallback email) |
| `EMAILS_URL` | нет | для `github` — `/user/emails` | дополнительный JSON-endpoint списка email (используется, если после `id_token`/`userinfo` email пуст или не подтверждён; выбирается `primary && verified` или первый `verified: true`) |
| `SCOPES` | нет | зависит от `KIND` | список scope через запятую |
| `OIDC` | нет | зависит от `KIND` | принудительный вкл/выкл OIDC-режима (`bool`) |

\* `USERINFO_URL` в `loadConfig` может быть пустым, но для non-OIDC-провайдера `broker` требует его при обработке callback.

### Пример: 5 одновременных провайдеров

```env
BASE_URL=https://auth.example.com
ISSUER=https://auth.example.com

OAUTH_PROVIDER_IDS=google,github,keycloak,gitlab,yandex
OAUTH_TRUST_EMAIL_PROVIDER_IDS=google,github,keycloak
OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS=keycloak

# 1. Google (пресет по id; callback: https://auth.example.com/oauth/google/callback)
OAUTH_GOOGLE_CLIENT_ID=...
OAUTH_GOOGLE_CLIENT_SECRET=...

# 2. GitHub (пресет по id: plain OAuth2 + /user + /user/emails)
OAUTH_GITHUB_CLIENT_ID=...
OAUTH_GITHUB_CLIENT_SECRET=...

# 3. Keycloak (авто-oidc по ISSUER; endpoints подтянутся через OIDC Discovery)
OAUTH_KEYCLOAK_ISSUER=https://sso.corp.example/realms/main
OAUTH_KEYCLOAK_CLIENT_ID=goauth
OAUTH_KEYCLOAK_CLIENT_SECRET=...

# 4. GitLab (явный KIND=oidc + OIDC Discovery + свои scopes)
OAUTH_GITLAB_KIND=oidc
OAUTH_GITLAB_ISSUER=https://gitlab.example.com
OAUTH_GITLAB_CLIENT_ID=...
OAUTH_GITLAB_SCOPES=openid,read_user,email

# 5. Yandex (plain oauth2 с явными URL и EMAILS_URL)
OAUTH_YANDEX_CLIENT_ID=...
OAUTH_YANDEX_CLIENT_SECRET=...
OAUTH_YANDEX_AUTH_URL=https://oauth.yandex.ru/authorize
OAUTH_YANDEX_TOKEN_URL=https://oauth.yandex.ru/token
OAUTH_YANDEX_USERINFO_URL=https://login.yandex.ru/info
OAUTH_YANDEX_EMAILS_URL=https://login.yandex.ru/emails
OAUTH_YANDEX_SCOPES=login:email,login:info
```

Недостающие обязательные переменные и несовпадения в политиках
собираются в одну fail-fast ошибку конфигурации при старте.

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

## Схема Dieza/OMR

- Клиент `dieza-auth` зарегистрирован на sso (goauth OP) с audience
  `dieza-auth`; fosite кладёт audience в `id_token.aud`, goauth
  проверяет `aud == upstream client_id`.
- Обмен code-to-token — без секрета, PKCE S256 (публичный клиент).
- Access-токен goauth по умолчанию имеет `aud == issuer` (когда
  `oidc.Config.Audience` не задан, как в конфигурации `cmd/server`).
- Ожидания на стороне OMR (вне этого репозитория):
  `OMR_SSO_LEGACY_ISSUER` для приёма legacy-issuer'а; идентичность
  аккаунта — `account_identity('sso', sub)`.
