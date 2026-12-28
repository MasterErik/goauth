# Архитектура goauth

Статус: пост-аудит (D1b, этапы A и B завершены). Единый источник правды по потоку авторизации, провайдерам,
токенам/сессиям и остановке процесса. Правила БД — `docs/database.md`,
модель угроз — `docs/SECURITY.md`.

## Карта пакетов (фактическая)

```
cmd/server/          # пример-приложение: env / -env-file fail-fast, -migrate, -bootstrap-clients,
                     #   -register-client, -check-config, wiring, MAILER=smtp, graceful shutdown
internal/crypto/     # argon2id (PHC), keyring AES-GCM-конвертов, HKDF-субключи
internal/totp/       # TOTP: policy, match ±1 шаг, anti-replay, backup-коды
internal/ratelimit/  # реестр лимитеров (x/time/rate), ClientIP с доверенными прокси
store/               # driver-free интерфейсы + модели (UserStore, ClientStore, ClientUpserter,
                     #   SessionStore, RefreshStore, EphemeralStore, KeyStore, EmailTokenStore,
                     #   TotpStore, OIDCRuntimeStore, FederatedIdentityStore,
                     #   FederatedIdentityLister)
store/postgres/      # реализация всех интерфейсов: pgxpool + database/sql + juice + мигратор
broker/              # AuthService: регистрация, логин, TOTP, refresh, OAuth-линковка и self-service link
oidc/                # OP на zitadel/oidc v3: storage-адаптер поверх store/*,
                     #   login-seam (PasswordLogin/TOTPLogin/FinalizeLogin/CompleteSessionLogin)
web/                 # HTTP: страницы, cookie-сессии (`__Host-`), headers, split rate limits, Mount OP, /favicon.ico
db/                  # схема auth (schema.hcl/schema.sql), миграции migrations/*.sql и embed.FS (`db.Migrations`)
```

Зависимости — только вниз: `cmd/server → web/broker/oidc → store` →
`internal/*`. Циклических импортов нет. Публичная поверхность:
`broker`, `oidc`, `web`, `store`, `store/postgres`; `internal/*` —
детали реализации (типы `internal/*` не утекают в экспортируемые
сигнатуры публичных пакетов — критерий D1b выполнен).

## Поток локальной авторизации (password)

```
POST /login ─ web.loginSubmit
  ├─ request_id пуст: broker.Login (argon2id verify, dummy-verify, pending-TOTP)
  │    ├─ LoginTOTPRequired → challenge в cookie (5 мин, in-memory) → POST /login/2fa
  │    │     └─ broker.CompleteTOTPLogin (anti-replay по last_timestep, lockout)
  │    └─ LoginSuccess → сессия: случайный токен 32Б → __Host-cookie;
  │         в БД sha256(token); каждая регистрация/логин = НОВАЯ строка (ротация)
  └─ request_id есть (OIDC-флоу): при валидной __Host-goauth-session и
       отсутствии prompt=login/истёкшего max_age — бесшовный SSO reuse
       (oidc.Storage.CompleteSessionLogin + ротация токена сессии с
       сохранением исходных auth_time и expires_at); иначе форма или
       idp_hint → oidc.Storage.PasswordLogin (при TOTPRequired
       password_user_sub персистится в auth.oidc_runtime_states, а любая
       устаревшая cookie goauth-totp-challenge очищается) → TOTPLogin →
       FinalizeLogin → redirect в /authorize/callback zitadel
```

Refresh-токены: семантика family+grace (ротация; повторное использование
после grace — отзыв семьи; в-grace — выдача преемника). Подробности и
restart-семантика — `docs/SECURITY.md` §5.

## Матрица ошибок завершения логина

Единая матрица HTTP-кодов для веток завершения логина в `web/handlers.go`
(хелперы `completeResultError` / `totpStepError`; применяется во всех ветках
`login2FA` и в `CompleteLoginWithResult`-пути `oauthCallback`):

| Ошибка | Код | Ответ |
|---|---|---|
| `oidc.ErrRequestDone` | 409 | message «Вход уже выполнен…» |
| `oidc.ErrRequestMismatch` | 409 | message «Вход уже выполнен…» (generic, без деталей) |
| `oidc.ErrRequestNotFound` | 410 | message «Вход истёк…» |
| `oidc.ErrPasswordStepRequired` | 410 | message «начните заново» |
| `oidc.ErrInvalidLoginResult` | 500 | message generic; `slog.Warn` без деталей |
| неверный код (`broker.ErrTOTPInvalid` и эквиваленты веток) | 401 | challenge-страница, retry (challenge жив) |
| нет challenge-cookie (прямой путь) | 400 | login-страница «Сессия входа истекла» |
| прочее | 500 | message generic |

Ошибки broker в `oauthCallback` (`HandleOAuthCallback`) — 403 generic
(поведение сохранено). Логирование — `slog.Warn` без внутренних деталей.

## Провайдеры идентичности

- Единый список провайдеров входа `AUTH_PROVIDERS` (обратная совместимость:
  `OAUTH_PROVIDER_IDS`; при пустом значении по умолчанию `email`):
  - встроенный провайдер `email` (пароль + TOTP) — `broker`; если `email` не
    указан в списке, парольные маршруты (`/register`, `/confirm-email`,
    `/password-reset*`, `/profile/change-password`, `POST /login`) отвечают `404`,
    а при единственном внешнем OAuth-провайдере `/login?request_id=...`
    автоматически редиректит на его `/oauth/<id>/begin`.
  - раскладка страницы входа управляется `LOGIN_LAYOUT` (`stack` |
    `providers-first` | `compact`) в чистом CSS без inline-скриптов.
- Федеративный OAuth2/OIDC (Google / GitHub / generic OIDC / OAuth2):
  `broker.BeginOAuthFlow` (state+verifier+nonce шифруются в
  `__Host-goauth-oauth-state` cookie, не в БД) → upstream →
  `HandleOAuthCallback` → линковка при подтверждённом провайдером email и
  доверии провайдеру (для неподтверждённого локального аккаунта — атомарный
  сброс пароля, TOTP, backup-кодов, email-токенов, сессий и refresh в
  `ClaimUnverifiedAccount`).
- Telegram OIDC (`KIND=telegram`, `https://oauth.telegram.org`, `PKCE S256`,
  `RS256` из смешанного JWKS с выбором RSA-ключей, `scopes=openid,profile`):
  email не отдаёт; по умолчанию `AllowSignupWithoutEmail=true`
  (`OAUTH_<ID>_ALLOW_SIGNUP_WITHOUT_EMAIL`), при первом входе создаётся
  аккаунт с `email_normalized = NULL` и ключом `(provider, subject)`; повторный
  вход возвращает тот же активный аккаунт (`AND u.deleted_at IS NULL` в
  `runtime_mapper.xml`). Отдельно в `broker/telegram.go` сохраняется
  HMAC-верификация Telegram Login Widget (HTTP-endpoint не смонтирован).
- Self-service привязка в `/profile`: `POST /profile/oauth/{provider}/link`
  (через опциональный потребительский интерфейс `web.OAuthLinker`) →
  `BeginOAuthLinkFlow` (аккаунты с email — только при `email_verified=true`;
  уже зарегистрированные email-less аккаунты — разрешено с автоматическим
  закреплением подтверждённого email доверенного провайдера через
  `SetUserVerifiedEmail` при отсутствии конфликта)
  → `__Host-goauth-oauth-state` (`LinkSub`) + маршрутный marker-cookie
  `goauth-oauth-link` (`Path=/oauth`) → `HandleOAuthLinkCallback`. Список
  привязанных способов читается через `store.FederatedIdentityLister`
  (`FederatedIdentitiesByUser`).
- Управление 2FA в `/profile`: `POST /profile/totp/backup-codes/regenerate`
  (подтверждение текущим TOTP-кодом) и `POST /profile/totp/disable`
  (подтверждение TOTP или резервным кодом, атомарный сброс TOTP и удаление
  резервных кодов).
- Прямой проброс `idp_hint` и SSO reuse: обёртка `authorizeEndpoint`
  пробрасывает активный `sub` в контекст (`oidc.WithSessionSubject`),
  проверяет `?idp_hint=` по allowlist `OAuthProviders`, удаляет его перед
  OP-декодером и добавляет в redirect `/login?request_id=...`. В `loginPage`
  сначала выполняется `tryReuseSessionForRequest` (`CompleteSessionLogin`),
  которая ротирует токен сессии (отзывая прежний хэш и ставя новую
  `__Host-goauth-session`), но **сохраняет исходные `auth_time` и
  `expires_at`** в новой строке `auth.sessions` и в `auth_time` OIDC-запроса
  — поэтому `max_age`, `id_token` `auth_time` и 24-часовой абсолютный TTL
  сессии продолжают действовать без сброса. Если SSO reuse не сработал и
  нет `prompt=none`, валидный `idp_hint` сразу перенаправляет на
  `/oauth/<provider>/begin?request_id=...`.
- Федеративный callback внутри OIDC-флоу: после `HandleOAuthCallback`
  брокер возвращает `LoginResult.OIDCRequestID` (сквозная связка через
  state-cookie); web завершает pending-запрос через
  `CompleteLoginWithResult` и возвращает браузер в OP-callback
  (`authCallbackRedirect`), а не на `/profile`. Ветка федеративного
  TOTP: challenge хранится в cookie `goauth-totp-challenge` (`Path=/login`,
  `HttpOnly`, `Secure`, `SameSite=Lax` — без префикса `__Host-`, так как
  `Path` ограничен `/login`), `request_id` передаётся в форме — завершение
  идёт через `CompleteTOTPLoginForRequest` (со строгой проверкой точного
  совпадения `requestID`) тем же механизмом. При парольном OIDC-входе с
  2FA (`PasswordLogin` → `TOTPRequired`) любая устаревшая cookie
  `goauth-totp-challenge` очищается, чтобы не перехватывать ветку
  `Storage.TOTPLogin`. Env-конфиг провайдеров, bootstrap-политика и
  сидирование — `docs/INTEGRATION.md`.

## OIDC OP (zitadel/oidc v3)

`oidc.NewProvider` строит op.Provider; `web.Mount` регистрирует
endpoints (`/authorize`, `/oauth/token`, discovery, JWKS, userinfo,
introspection, revoke, end-session), а также `GET /favicon.ico`
(`204 No Content`). При старте `EnsureSigningKey` сразу расшифровывает
и парсит активный ключ подписи (`parseSigningKey`), а `cmd/server` может
подключать предыдущие мастер-ключи (`APP_MASTER_KEY_PREVIOUS`) в
мультиключевой `crypto.Keyring`. Клиенты в `auth.clients` несут
`application_type` (`'web'` | `'native'`), который маппится в
`opClient.ApplicationType()` (`op.ApplicationTypeNative` открывает
custom schemes и RFC 8252 loopback). `IDTokenUserinfoClaimsAssertion()`
возвращает `true` (`id_token` включает `email` и `email_verified` при
`scope=email`), а `GetPrivateClaimsFromRequest` добавляет claim `"scope"`
(RFC 9068 §2.2, из `request.GetScopes()`) в access JWT.

Обёртка `endSessionEndpoint` поверх `/end_session` отзывает сессию в БД
и очищает `__Host-goauth-session`, только если OP вернул `2xx/3xx` и
запрос содержит непустой `id_token_hint` или является `same-origin` POST.
Runtime-состояние OP (pending auth-requests, refresh/access-мета,
tombstones кодов) — таблица `auth.oidc_runtime_states` (переживает
рестарт). При рестарте до обмена кода на `/oauth/token` auth-request
восстанавливается из `auth.oauth_codes`, но `amr` фиксируется в `["pwd"]`
(двухфакторность уже выпущенного кода не восстанавливается, см.
`docs/SECURITY.md` §5). При рестарте между `PasswordLogin` (`TOTPRequired`)
и `TOTPLogin` `password_user_sub` сохраняется в `auth.oidc_runtime_states`,
поэтому OIDC 2FA шаг переживает рестарт. Повторное предъявление кода в
пределах `AuthCodeGrace` (по умолчанию 10 с) отклоняется без отзыва
refresh-семьи (защита от double-submit), после `AuthCodeGrace` — отзывает
всю семью. Журнал ревизий Atlas живёт в отдельной схеме
`atlas_schema_revisions` (не часть `auth`, не public — учёт в rollback,
см. `docs/database.md`). Ключи подписи RS256 — `auth.signing_keys`,
приватный ключ в AES-GCM конверте; JWKS отдаёт только публичные компоненты
с явным `Cache-Control` для снижения повторных запросов. В `oidc.Storage`
методы `SigningKey` и `KeySet` используют in-memory TTL-кэш на 1 минуту
(чтобы не обращаться к БД и не расшифровывать RSA-ключ на каждую подпись
или запрос JWKS); ротация истекающего активного ключа выполняется атомарно
под транзакционным advisory-lock в PostgreSQL (`pg_advisory_xact_lock`),
исключая гонки при одновременном старте/ротации нескольких инстансов.
Отклонение `typ=JWT` vs RFC 9068 — `docs/SECURITY.md` §4.

Исходящие runtime-запросы `broker` к внешним OAuth2/OIDC-провайдерам
(token exchange, userinfo, emails, JWKS) используют выделенный компактный
`http.Transport` с ограниченными idle-соединениями и таймаутами поверх
`UPSTREAM_TIMEOUT` (стартовый OIDC Discovery в `cmd/server` выполняется
однократно при инициализации под тем же `UPSTREAM_TIMEOUT`).

## HTTP-лимитеры и сессии

В `web.Server` лимитеры разделены по поверхностям: `perAuthorizeIP` для
`GET /authorize` (`60/мин`, burst `30`, настраивается в `web.Config`),
`perFormIP` для GET-форм (`/login`, `/register`, `/password-reset`,
`/resend-confirmation`, `30/мин`, burst `20`), `perLoginIP` для
`POST /login` (`5/мин`, burst `5`), `perTOTPIP` для `POST /login/2fa`
(`10/мин`, burst `10` — чтобы серверный TOTP lockout БД `5/15м`
срабатывал раньше IP-429), `perIdentity` (`5/мин`),
`perProfileIP`/`perOAuthIP`/`perConfirmIP`/`perIP` и `perClientToken`
(`600/мин`, burst `100` на `/oauth/token`). Адреса/CIDR из
`TRUSTED_PROXIES` предпарсятся один раз при инициализации (без повторного
парсинга строк на каждый запрос). В `cmd/server` на `http.Server` выставлен
`MaxHeaderBytes = 32 KiB`; на статическом `/assets/style.css` (и на JWKS)
выставляется `Cache-Control` для кэширования публичных ресурсов (при
сохранении `Cache-Control: no-store` на `/oauth/token`, `/profile` и
страницах TOTP). Эндпоинт `/healthz` при заданном `web.Config.HealthCheck`
(`db.Ping` в `cmd/server`) проверяет БД с таймаутом 2с и возвращает
`503 unavailable` при ошибке; бинарь `cmd/server` также поддерживает флаг
`-healthcheck` (локальный probe `/healthz` по `HTTP_ADDR` для `HEALTHCHECK`
в distroless-контейнере без `curl`/`wget`).

Stateful cookie `__Host-goauth-session`; в БД `auth.sessions` хранится
sha256(token), auth_time, last_seen_at, expires_at. Idle 12ч
(last_seen + touch), absolute 24ч. Idle-истёкшая сессия удаляется
по одиночной записи (`DELETE FROM auth.sessions WHERE id_hash = ...`
через `TouchSessionLastSeen`/`RevokeSessionByTokenHash` — потребительский
интерфейс `web`, реализация `postgres`).

## Остановка

SIGINT/SIGTERM → `signal.NotifyContext` → `http.Server.Shutdown`
(drain активных запросов, таймаут из конфига) → закрытие pgxpool.
На обёртке `database/sql` поверх `pgxpool` выставляется `SetMaxIdleConns(0)`
(возврат соединений напрямую в `pgxpool`, где действуют `DB_MAX_CONNS`,
`DB_MIN_CONNS`, `DB_MAX_CONN_IDLE_TIME`, `DB_HEALTH_CHECK_PERIOD`), а на
конфигурации `pgxpool` ограничиваются `StatementCacheCapacity = 64` и
`DescriptionCacheCapacity = 64` для контроля RSS на соединение.
Собственных фоновых горутин и тикеров нет: очистка истёкших записей
(`sessions`, `email_tokens`, `oauth_codes`, `oauth_ephemeral_states`,
`oidc_runtime_states`, `refresh_tokens`) выполняется лениво
(`oidc.Storage.maybeCleanupRuntime` с троттлингом не чаще раза в 10 мин
и вызовами `CleanupExpired*`; для `auth.refresh_tokens` удаление
истёкших строк ограничено батчем `LIMIT 1000`, отозванные строки до
`expires_at` не затрагиваются), in-memory карты состояния (`authReqStore`,
`refreshMetaStore`, `accessMetaStore`, `usedCodeStore`,
`AuthService.pending`) имеют жёсткие лимиты с ленивым purge и вытеснением
самой старой записи, лимитеры — без тикеров; health-check pgxpool —
библиотечный.

## Конфигурация

Все секреты и параметры — env (`cmd/server/config.go`, таблица в
README) либо внешний `.env`-файл (`-env-file` / `ENV_FILE`,
`cmd/server/envfile.go`, при приоритете явных переменных окружения).
Валидация fail-fast до открытия соединений; ошибки агрегируются.
Несекретный `config.yaml` не используется (env-only).
Контейнерная сборка описана в `Dockerfile` (multi-arch `linux/amd64`,
`linux/arm64`, `distroless/static-debian12:nonroot`, `GOMEMLIMIT=96MiB`,
`HEALTHCHECK` через `/goauth-server -healthcheck`, без `docker-compose.yml`).
Для деплоя на пустую внешнюю PostgreSQL поддерживаются встроенный
Atlas-совместимый мигратор (`-migrate` / `AUTO_MIGRATE=true`, таблица
`atlas_schema_revisions.atlas_schema_revisions`) и инициализация
публичных OIDC-клиентов (`OIDC_CLIENTS`, `-bootstrap-clients`,
`-register-client`).
