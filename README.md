# goauth

Библиотека аутентификации для Go + пример приложения (cmd/server):
пароли argon2id, cookie-сессии, TOTP-2FA, refresh-токены с ротацией и
отзывом семей, OAuth2/OIDC-провайдер (OP) поверх zitadel/oidc, федеративный
вход, HTTP-слой login/register/reset/profile с rate limiting и security
headers. PostgreSQL — единственное внешнее хранилище.

Документация на русском; код и идентификаторы — английские.

- Модель угроз и политика раскрытия: `docs/SECURITY.md`
- Архитектура: `docs/ARCHITECTURE.md`
- Схема и правила БД: `docs/database.md`
- Гейты и тесты: `docs/TESTING.md`

## Что это

Go-модуль `github.com/mastererik/goauth` с публичными пакетами:

| Пакет | Назначение |
|---|---|
| `broker` | Бизнес-логика: регистрация, логин, пароли, TOTP, refresh-ротация, OAuth-линковка |
| `oidc` | OIDC-провайдер (OP) поверх zitadel/oidc v3 + login-seam для web-страниц |
| `web` | HTTP-слой: страницы, cookie-сессии (`__Host-`), security headers, rate limiting, монтаж OP |
| `store` | Driver-free интерфейсы и модели хранилища |
| `store/postgres` | Реализация всех интерфейсов на PostgreSQL (pgxpool + juice) |

Внутренние (без semver, не публичные): `internal/crypto` (argon2id,
AES-GCM конверты, HKDF-субключи), `internal/totp`, `internal/ratelimit`.

`cmd/server` — рабочий пример сборки всего вместе (не библиотека):
env-конфигурация fail-fast, wiring, graceful shutdown.

## Быстрый старт (cmd/server)

```bash
# Схема БД (PostgreSQL 14+). db/schema.sql генерируется из db/schema.hcl
# (`make db-schema-sql`) — руками файл не править; для консистентных ревизий
# Atlas предпочтителен `make db-apply`
psql "$DATABASE_URL" -f db/schema.sql

# Переменные окружения
export DATABASE_URL='postgres://user:pass@localhost:5432/goauth'
export ISSUER='https://auth.example.com'
export BASE_URL='https://auth.example.com'
export APP_MASTER_KEY=$(openssl rand -hex 32)   # 32+ байта, hex или base64
# опционально: APP_MASTER_KEY_ID, APP_MASTER_KEY_PREVIOUS, MAILER=smtp, TRUSTED_PROXIES, TTL-и, argon-параметры

CGO_ENABLED=0 go build -ldflags='-s -w' -o goauth-server ./cmd/server
./goauth-server   # слушает :8080
```

Первый старт сам создаёт активный ключ подписи RS256 (advisory-lock
в БД — безопасно при нескольких инстансах) и при последующих стартах
проверяет расшифровку активного ключа текущим keyring (`EnsureSigningKey`
fail-fast). По умолчанию `MAILER=log`: письма регистрации/сброса
фиксируются в лог без токенов и ссылок; для отправки писем в продакшене
включите `MAILER=smtp` (`SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`,
`SMTP_USER`, `SMTP_PASS`, `SMTP_TLS_MODE`) либо подключите свой
`broker.Mailer` при программном wiring.

Программный wiring (внешний потребитель реализует потребительские интерфейсы
`broker.EnvelopeKeyring` и `oidc.EnvelopeKeyring`; `broker.Config.Hasher`
опционален — при `nil` создаётся дефолтный argon2id-хешер; готовые адаптеры
поверх `internal/crypto` см. в `cmd/server/main.go`):

```go
db, _ := postgres.Open(ctx, dsn, postgres.PoolConfig{})
svc, _ := broker.NewAuthService(broker.Config{
	BaseURL: baseURL, Mailer: myMailer, Keyring: myBrokerKeyring,
	Users: db, Sessions: db, Refresh: db, EmailTokens: db, Totp: db, BackupCodes: db, Federated: db,
})
provider, storage, _ := oidc.NewProvider(ctx, oidc.Config{
	Issuer: issuer, Broker: svc, Keyring: myOIDCKeyring,
	Users: db, Clients: db, Keys: db, Ephemeral: db, Sessions: db, Refresh: db, Runtime: db,
})
server, _ := web.New(web.Config{ Broker: svc, Provider: provider, Storage: storage, /* ... */ })
mux := http.NewServeMux(); server.Mount(mux)
```

## Компиляция

Требования: Go 1.27+ (директива `go 1.27.0`, toolchain зафиксирован на
go1.27.5; проверено на go1.27.5 windows/amd64), для миграций ниже —
Atlas CLI и PostgreSQL 14+ (проверено на 18). Зависимости подняты до
последних версий (juice v1.27.2, zitadel/oidc v3.55.1, x/time v0.16.0,
pgx v5.13.0); перед bump любой зависимости проверять `go`-директиву в её
`.mod` и синхронно обновлять `go.mod`.

```bash
# Библиотека целиком: все пакеты, vet, тесты
go build ./...
go vet ./...
go test ./...
make check    # единый гейт: fmt-check + vet + build + test + db-validate + db-schema-drift
              # (на Windows без make — команды выше по отдельности)

# Исполняемый сервер (cmd/server): статический обрезанный бинарь, ~18,1 МБ
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o goauth-server ./cmd/server
./goauth-server   # нужны обязательные env из таблицы ниже + применённая схема БД

# Гоночный режим тестов (ключевые пакеты):
go test -race ./web/... ./oidc/... ./broker/... ./internal/...
```

## Запуск в Docker

В корне репозитория находится multi-stage `Dockerfile`: статический бинарь
собирается в `golang:1.27.5-alpine` (`GOTOOLCHAIN=local`, `CGO_ENABLED=0`) и
упаковывается в минимальный образ `gcr.io/distroless/static-debian12:nonroot`
(содержит CA-сертификаты для HTTPS OAuth/SMTP TLS, `tzdata`, непривилегированного
пользователя `nonroot:nonroot`, `HTTP_ADDR=:8080`, `GOMEMLIMIT=96MiB` и встроенный
`HEALTHCHECK` через `/goauth-server -healthcheck`).

`docker-compose.yml` в проекте не используется: контейнер подключается к внешней
или локальной PostgreSQL (схема/миграции применяются отдельно — см. раздел
«Миграции»).

```bash
# Сборка образа
docker build -t goauth:local .

# Запуск с жёстким лимитом памяти (без swap) и подключением к локальной PostgreSQL на хосте
docker run --rm --name goauth \
  --memory=128m --memory-swap=128m --cpus=2 \
  --add-host=host.docker.internal:host-gateway \
  -p 8080:8080 \
  -e GOMEMLIMIT=96MiB \
  -e DATABASE_URL='postgres://user:pass@host.docker.internal:5432/goauth?sslmode=disable' \
  -e ISSUER='https://auth.example.com' \
  -e BASE_URL='https://auth.example.com' \
  -e APP_MASTER_KEY="$(openssl rand -hex 32)" \
  goauth:local
```

Для передачи секретов из локального `.env` (он в `.gitignore`) можно использовать
`--env-file .env` (в `DATABASE_URL` вместо `localhost` указать `host.docker.internal`
для локальной БД на хосте либо адрес внешней PostgreSQL; для внешней БД флаг
`--add-host=host.docker.internal:host-gateway` можно опустить). Равенство
`--memory-swap=128m` и `--memory=128m` отключает swap контейнера.

### Расчёт памяти под пик Argon2id

Основной кратковременный пик RAM даёт параллельное хэширование паролей:

```text
пик Argon2id = PASSWORD_SEMAPHORE_CAP × ARGON_MEMORY_KIB
```

При дефолтах (`ARGON_MEMORY_KIB=19456`, т.е. 19 MiB на один вызов):

- **`PASSWORD_SEMAPHORE_CAP=2` (дефолт):** пик Argon2id ≈ `38 MiB` (`2 × 19456 KiB`).
  С учётом базового RSS Go runtime, стеков, буферов HTTP/TLS и кэшей пула БД
  рекомендуется `--memory=128m --memory-swap=128m` и `GOMEMLIMIT=96MiB` (~75%
  лимита контейнера, чтобы GC успевал освобождать память до cgroup OOM).
- **`PASSWORD_SEMAPHORE_CAP=1`:** пик Argon2id ≈ `19 MiB` (`1 × 19456 KiB`).
  Достаточно `--memory=96m --memory-swap=96m` и `GOMEMLIMIT=72MiB`.

При увеличении `ARGON_MEMORY_KIB` или `PASSWORD_SEMAPHORE_CAP` пропорционально
увеличивайте `--memory` / `--memory-swap` и держите `GOMEMLIMIT` на уровне ~75%
от лимита контейнера.

## Миграции (Atlas, PostgreSQL): runbook

Источник истины по схеме — декларативный `db/schema.hcl`;
`db/schema.sql` — сгенерированный артефакт (`make db-schema-sql`),
вручную не редактируется. Миграции в
`db/migrations/` генерируются Atlas'ом, вручную не пишутся и после
применения не редактируются (правка только новой миграцией через diff).
Atlas ведёт журнал ревизий в **отдельной** схеме `atlas_schema_revisions`
(таблица `atlas_schema_revisions.atlas_schema_revisions`) — она не часть
схемы `auth`. Поэтому rollback «дропом одной схемы auth» не работает:
после него `db-apply` считает миграции уже применёнными и не создаёт
схему заново (проверено: после `DROP SCHEMA auth` — «No migration files
to execute»). Полная очистка обязана дропать обе схемы — так делают
`make db-clean-schema` / `make db-reset` (с защитой от случайного
запуска на рабочей базе: разрешены только базы `*_test`/`*_atlas_dev`,
иначе — `GOAUTH_ALLOW_DESTRUCTIVE=yes`).

### (a) Один раз: создать три базы и записать .env

```bash
createdb goauth             # DATABASE_URL            — рабочая БД приложения
createdb goauth_atlas_dev   # ATLAS_DEV_URL           — пустая песочница Atlas для diff
createdb goauth_test        # GOAUTH_TEST_DATABASE_URL — одноразовая БД интеграционных тестов

# .env в корне (в .gitignore). Шаблон: .env.example
DATABASE_URL=postgres://postgres:***@localhost:5432/goauth?sslmode=disable
ATLAS_DEV_URL=postgres://postgres:***@localhost:5432/goauth_atlas_dev?sslmode=disable
GOAUTH_TEST_DATABASE_URL=postgres://postgres:***@localhost:5432/goauth_test?sslmode=disable

# Atlas CLI: официальный бинарь в PATH или go install ariga.io/atlas/cmd/atlas@latest;
# если бинарь не в PATH — make ATLAS=/path/to/atlas db-apply
set -a; source .env; set +a
```

Сервер и make сам `.env` не читают — перед любой командой ниже переменные
нужно загрузить в окружение (`set -a; source .env; set +a`).

### (b) Первый запуск и проверка

```bash
make db-apply         # применяет миграции на DATABASE_URL
make db-status        # ожидаемо: Current Version = 20261217073118, Pending Files: 0
make db-inspect       # дамп живой схемы (atlas schema inspect) — что реально в БД
make db-schema-diff   # живая БД против db/schema.hcl: ожидаемо "Schemas are synced"
make db-verify        # агрегат: db-inspect + db-schema-diff + db-status
```

`make db-init` = `db-apply` + `db-verify` одним вызовом (сами базы
он не создаёт — это работа оператора, см. шаг (a)).

### (c) Изменение схемы

```bash
# правите db/schema.hcl, затем:
make db-schema-sql    # перегенерировать db/schema.sql из HCL (не редактировать вручную)
make db-diff MIGRATION_NAME=<имя>   # на ATLAS_DEV_URL -> db/migrations/<timestamp>_*.sql + atlas.sum
                      # СГЕНЕРИРОВАННЫЙ SQL ПРОСМОТРЕТЬ перед коммитом
make db-apply         # применяет новую миграцию
make db-schema-diff   # ожидаемо пустой вывод ("Schemas are synced")
make db-status        # Pending Files: 0
```

Коммит: `db/schema.hcl` + перегенерированный `db/schema.sql` +
новая миграция + `atlas.sum` одним коммитом.

### (d) Rollback: полная очистка/сброс

ВНИМАНИЕ — уничтожает все данные в целевой базе:

```bash
make db-clean-schema  # DROP SCHEMA auth + atlas_schema_revisions (только *_test/*_atlas_dev)
make db-reset         # то же + повторное применение миграций с нуля
# намеренный сброс рабочей базы: GOAUTH_ALLOW_DESTRUCTIVE=yes make db-reset
```

Быстрый первый запуск без Atlas (локально): `psql "$DATABASE_URL" -f
db/schema.sql` создаёт схему `auth` со всеми таблицами сразу
(`db/schema.sql` сгенерирован из `db/schema.hcl`, править нельзя —
менять HCL и перегенерировать `make db-schema-sql`). Учтите:
Atlas применённые так миграции не знает, для консистентности предпочитайте
`make db-apply`.

Типичные проблемы:

- `checksum mismatch` после checkout на Windows: файлы миграций обязаны
  быть LF (`.gitattributes`: `*.sql` и `db/migrations/atlas.sum` уже с
  `eol=lf`). Если содержимое не менялось, а только EOL — `atlas migrate
  hash --env goauth --config file://db/atlas.hcl` и закоммитить новый
  `atlas.sum`; если содержимое реально правили — не rehash'ить, нужна
  новая forward-миграция.
- После дропа только `auth` и `db-apply` выводит «No migration files
  to execute», а таблиц нет: журнал ревизий остался в
  `atlas_schema_revisions`. Лечится `make db-clean-schema` + `make db-apply`.
- `db-diff`/`db-schema-diff` жалуются на dev-базу: `ATLAS_DEV_URL` должен
  указывать на отдельную пустую одноразовую БД, не на рабочую.
- `db-schema-diff` требует ПУСТУЮ dev-базу: если она жалуется
  «connected database is not clean: found schema
  atlas_schema_revisions» — в `ATLAS_DEV_URL` остались ревизии Atlas
  (например, после `db-diff`/apply). Очистите dev-базу (drop схем `auth`
  и `atlas_schema_revisions`) и повторите. Рабочая БД при этом может
  содержать журнал ревизий — он исключается (`--exclude
  "atlas_schema_revisions.*"` уже в таргете).
- `db-schema-diff` не пуст после `db-apply`: причину искать в `schema.hcl`
  (типы, дефолты, partial-индексы, UNLOGGED) и перегенерировать миграцию
  до коммита; на ещё не боевой чистой базе допустимо `make db-reset`.
- `db-diff` пуст, но схема «не та» (например, после ручного ALTER TABLE):
  `atlas migrate diff` не смотрит в живую БД — начинать с `make db-inspect`
  (что реально в БД), затем `make db-schema-diff` (БД против desired).
  Компенсация — новой forward-миграцией, `atlas schema apply` не используется.
- На этом хосте MSYS make не наследует экспортированные переменные:
  передавать явно — `make db-verify DATABASE_URL=... ATLAS_DEV_URL=...`
  (или `env VAR=... make ...`).
- Интеграционные тесты миграциями не являются: отдельный
  `GOAUTH_TEST_DATABASE_URL`, одноразовая БД (пересоздаёт схему `auth`),
  запускать с `-p 1` (см. `docs/TESTING.md`).

## Переменные окружения cmd/server

| Переменная | Обязательна | Дефолт | Смысл |
|---|---|---|---|
| `DATABASE_URL` | да | — | DSN PostgreSQL |
| `DB_MAX_CONNS` | нет | `3` | максимум соединений пула `pgxpool` (`>= 1`) |
| `DB_MIN_CONNS` | нет | `0` | минимум idle-соединений пула `pgxpool` (`0 <= DB_MIN_CONNS <= DB_MAX_CONNS`) |
| `DB_MAX_CONN_IDLE_TIME` | нет | `1m` | время жизни простоявшего соединения в пуле (`> 0`) |
| `DB_HEALTH_CHECK_PERIOD` | нет | `5m` | период health-check пула `pgxpool` (`> 0`) |
| `ISSUER` | да | — | issuer OIDC (`http(s)`); схема, host и эффективный порт обязаны совпадать с `BASE_URL` |
| `BASE_URL` | да | — | абсолютный `http(s)` URL приложения (ссылки писем); схема, host и порт обязаны совпадать с `ISSUER` |
| `APP_MASTER_KEY` | да | — | мастер-ключ конвертов (hex/base64, ≥32 байт) |
| `APP_MASTER_KEY_ID` | нет | `master` | id активного ключа keyring |
| `APP_MASTER_KEY_PREVIOUS` | нет | пусто | предыдущие мастер-ключи `key_id1:key1,key_id2:key2` (≥32 байт каждый, без коллизии с `APP_MASTER_KEY_ID`) для ротации ключей конвертов |
| `ACCESS_TTL` | нет | `15m` | TTL access-токена (окно отзыва) |
| `REFRESH_TTL` | нет | `720h` | TTL refresh (30 дней) |
| `REFRESH_GRACE` | нет | `10s` | grace повторного использования refresh |
| `SESSION_ABSOLUTE_TTL` | нет | `24h` | абсолютный TTL сессии |
| `SESSION_IDLE_TTL` | нет | `12h` | idle-таймаут сессии |
| `TRUSTED_PROXIES` | нет | пусто | IP/CIDR через запятую для X-Forwarded-For; парсинг принимает любой валидный IP или CIDR, иначе fail-fast при старте (агрегация клиентских IPv6 в `internal/ratelimit` — по /64) |
| `TELEGRAM_BOT_TOKEN` | нет | пусто | резервируется для legacy widget API в `broker`; браузерный Telegram OIDC настраивается через `OAUTH_TELEGRAM_*` (`KIND=telegram`) |
| `TOTP_ISSUER` | нет | `goauth` | issuer в otpauth-URI |
| `MAILER` | нет | `log` | отправка писем: `log` (dev, без токенов в логах) или `smtp` |
| `SMTP_HOST` | при `MAILER=smtp` | пусто | hostname или IP SMTP-сервера (без порта) |
| `SMTP_PORT` | нет | `587` | порт SMTP (`1..65535`) |
| `SMTP_FROM` | при `MAILER=smtp` | пусто | адрес отправителя (валидный RFC 5322 email, без CR/LF) |
| `SMTP_USER` / `SMTP_PASS` | нет | пусто | логин и пароль SMTP AUTH (задаются либо оба, либо оба пусты) |
| `SMTP_TLS_MODE` | нет | `starttls` | режим TLS: `starttls` или `smtps` (implicit TLS, минимум TLS 1.2) |
| `ARGON_MEMORY_KIB` / `ARGON_ITERATIONS` / `ARGON_PARALLELISM` | нет | 19456/2/1 | параметры argon2id |
| `PASSWORD_SEMAPHORE_CAP` | нет | `2` | предел параллельных хэширований |
| `AUTH_PROVIDERS` | нет | `email` | упорядоченный список провайдеров входа через запятую (напр. `email,google,github,telegram`); встроенный `email` включает парольный вход/регистрацию/сброс/смену пароля, его отсутствие полностью отключает парольные маршруты (`404`); обратный алиас `OAUTH_PROVIDER_IDS` (нельзя задавать одновременно с `AUTH_PROVIDERS`); префиксы внешних id (`OAUTH_<PREFIX>_`) обязаны быть уникальными |
| `LOGIN_LAYOUT` | нет | `stack` | раскладка страницы входа: `stack` (строго в порядке `AUTH_PROVIDERS`), `providers-first` (внешние провайдеры выше формы `email`) или `compact` (компактная сетка кнопок) |
| `OAUTH_TRUST_EMAIL_PROVIDER_IDS` | нет | пусто | список внешних id из `AUTH_PROVIDERS` через запятую, которым разрешена линковка по подтверждённому email (fail-fast на неизвестный id, `email` или `telegram`; для `facebook` игнорируется) |
| `OAUTH_SUBJECT_AS_SUB_PROVIDER_IDS` | нет | пусто | список внешних id из `AUTH_PROVIDERS` через запятую, для новых аккаунтов которых `sub` = upstream `subject` (fail-fast на неизвестный id или `email`) |
| `OAUTH_<ID>_*` | `CLIENT_ID` — да; `AUTH_URL`/`TOKEN_URL` — для non-OIDC | см. `docs/INTEGRATION.md` | переменные внешнего провайдера `<ID>`: `KIND` (`google`/`github`/`telegram`/`oidc`/`oauth2`), `ISSUER`, `AUTH_URL`, `TOKEN_URL`, `JWKS_URL`, `USERINFO_URL`, `EMAILS_URL`, `SCOPES`, `OIDC`, `ALLOW_SIGNUP_WITHOUT_EMAIL` (дефолт `true` для `telegram`, `false` для остальных); для OIDC с `ISSUER` пустые `AUTH_URL`/`TOKEN_URL`/`JWKS_URL` дотягиваются через discovery; callback всегда `BASE_URL/oauth/<id>/callback` |
| `UPSTREAM_TIMEOUT` | нет | `10s` | лимит одного upstream-вызова внешнего провайдера (token exchange, userinfo, emails, JWKS, стартовый OIDC discovery); пусто/`0` — дефолт, отрицательное — fail-fast |
| `HTTP_READ_HEADER_TIMEOUT` / `HTTP_READ_TIMEOUT` / `HTTP_WRITE_TIMEOUT` / `HTTP_IDLE_TIMEOUT` / `HTTP_SHUTDOWN_TIMEOUT` | нет | 10s/30s/60s/2m/10s | таймауты http.Server и drain |

Секреты передаются только через env; локальный `.env` в корне проекта
в .gitignore и в репозиторий не попадает (сервер сам `.env` не читает —
значения нужно загрузить в окружение, см. «Миграции»).

## Ограничения (текущие)

- Только публичные (public) OIDC-клиенты; confidential-клиенты — этап 7.
- Rate limits в памяти процесса: один инстанс. Горизонтальное
  масштабирование требует внешнего limiter'а или sticky-балансировки.
- QR-код на странице TOTP не генерируется (критерии выбора библиотеки
  не выполнены — см. `docs/SECURITY.md` §6): секрет и otpauth-URI
  показываются текстом.
- Токены `typ=JWT` вместо RFC 9068 `at+jwt` — ограничение zitadel/oidc
  (детали и guidance для resource-серверов: `docs/SECURITY.md` §4).
- Деятельность OP и линковка персистентны в PostgreSQL (переживают
  рестарт); pending-TOTP логины для прямого `/login` живут в памяти
  процесса (TTL 5 минут — рестарт = повторный вход), а 2FA-шаг внутри
  OIDC-флоу (`request_id`) персистит `password_user_sub` в
  `auth.oidc_runtime_states` и переживает рестарт.

## Разработка

```bash
make check            # gofmt + vet + build + test
go test -race ./...
GOAUTH_TEST_DATABASE_URL=... go test -tags integration ./store/... ./oidc/...
```

56 модулей в графе зависимостей (`go list -m all`, включая корневой модуль). Go 1.27+ (директива
`go 1.27.0`, toolchain зафиксирован на go1.27.5).
