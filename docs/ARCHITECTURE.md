# Архитектура goauth

Статус: пост-аудит (D1b завершён). Единый источник правды по потоку авторизации, провайдерам,
токенам/сессиям и остановке процесса. Правила БД — `docs/database.md`,
модель угроз — `docs/SECURITY.md`.

## Карта пакетов (фактическая)

```
cmd/server/          # пример-приложение: env fail-fast, wiring, graceful shutdown
internal/crypto/     # argon2id (PHC), keyring AES-GCM-конвертов, HKDF-субключи
internal/totp/       # TOTP: policy, match ±1 шаг, anti-replay, backup-коды
internal/ratelimit/  # реестр лимитеров (x/time/rate), ClientIP с доверенными прокси
store/               # driver-free интерфейсы + модели (UserStore, SessionStore,
                     #   RefreshStore, EphemeralStore, KeyStore, EmailTokenStore,
                     #   TotpStore, OIDCRuntimeStore)
store/postgres/      # реализация всех интерфейсов: pgxpool + database/sql + juice
broker/              # AuthService: регистрация, логин, TOTP, refresh, OAuth-линковка
oidc/                # OP на zitadel/oidc v3: storage-адаптер поверх store/*,
                     #   login-seam (PasswordLogin/TOTPLogin/FinalizeLogin)
web/                 # HTTP: страницы, cookie-сессии, headers, rate limits, Mount OP
db/schema.hcl        # схема auth (декларативная, источник истины;
                     #   db/schema.sql — сгенерированный артефакт)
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
  └─ request_id есть (OIDC-флоу): oidc.Storage.PasswordLogin/
       TOTPLogin → FinalizeLogin → redirect в /authorize/callback zitadel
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

- Локальный (пароль + TOTP) — `broker`.
- Федеративный OAuth2/OIDC (Google-класс): `broker.BeginOAuthFlow`
  (state+verifier+nonce шифруются в `__Host-goauth-oauth-state` cookie,
  не в БД) → upstream → `HandleOAuthCallback` → линковка только при
  локально подтверждённом email и доверии провайдеру.
- Telegram Login Widget: верификация HMAC подписи — `broker`, endpoint
  в web пока не смонтирован (токен резервируется в конфиге).
- Федеративный callback внутри OIDC-флоу: после `HandleOAuthCallback`
  брокер возвращает `LoginResult.OIDCRequestID` (сквозная связка через
  state-cookie); web завершает pending-запрос через
  `CompleteLoginWithResult` и возвращает браузер в OP-callback
  (`authCallbackRedirect`), а не на `/profile`. Ветка федеративного
  TOTP: challenge в cookie `__Host-`-класса, `request_id` в форме —
  завершение через `CompleteTOTPLoginForRequest` тем же механизмом. Env-конфиг
  провайдеров, bootstrap-политика и сидирование — `docs/INTEGRATION.md`.

## OIDC OP (zitadel/oidc v3)

`oidc.NewProvider` строит op.Provider; `web.Mount` регистрирует
endpoints (`/authorize`, `/oauth/token`, discovery, JWKS, userinfo,
introspection, revoke, end-session). Runtime-состояние OP
(pending auth-requests, refresh-мета, tombstones кодов) — таблица
`auth.oidc_runtime_states` (переживает рестарт). При рестарте до
обмена кода на `/oauth/token` auth-request восстанавливается из
`auth.oauth_codes`, но `amr` фиксируется в `["pwd"]` (двухфакторность
уже выпущенного кода не восстанавливается, см. `docs/SECURITY.md` §5).
Повторное предъявление кода в пределах `AuthCodeGrace` (по умолчанию
10 с) отклоняется без отзыва refresh-семьи (защита от double-submit),
после `AuthCodeGrace` — отзывает всю семью. Журнал ревизий Atlas
живёт в отдельной схеме `atlas_schema_revisions` (не часть `auth`,
не public — учёт в rollback, см. `docs/database.md`). Ключи подписи RS256 —
`auth.signing_keys`, приватный ключ в AES-GCM конверте; JWKS отдаёт
только публичные компоненты. Отклонение `typ=JWT` vs RFC 9068 —
`docs/SECURITY.md` §4.

## Сессии

Stateful cookie `__Host-goauth-session`; в БД `auth.sessions` хранится
sha256(token), auth_time, last_seen_at, expires_at. Idle 12ч
(last_seen + touch), absolute 24ч. Idle-истёкшая сессия гасится
по одиночной записи (TouchSessionLastSeen/RevokeSessionByTokenHash —
потребительский интерфейс web, реализация postgres).

## Остановка

SIGINT/SIGTERM → `signal.NotifyContext` → `http.Server.Shutdown`
(drain активных запросов, таймаут из конфига) → закрытие pgxpool.
Собственных фоновых горутин и тикеров нет: очистка истёкших записей
(`email_tokens`, `oauth_codes`, `oauth_ephemeral_states`,
`oidc_runtime_states`, `refresh_tokens`) выполняется лениво
(`oidc.Storage.maybeCleanupRuntime` с троттлингом не чаще раза в 10 мин
и вызовами `CleanupExpired*`), лимитеры — без тикеров; health-check
pgxpool — библиотечный.

## Конфигурация

Все секреты и параметры — env (`cmd/server/config.go`, таблица в
README). Валидация fail-fast до открытия соединений; ошибки
агрегируются. Несекретный `config.yaml` не используется (env-only).
