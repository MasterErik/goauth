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

Go-модуль `goauth` с публичными пакетами:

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
# Схема БД (PostgreSQL 14+)
psql "$DATABASE_URL" -f db/schema.sql

# Переменные окружения
export DATABASE_URL='postgres://user:pass@localhost:5432/goauth'
export ISSUER='https://auth.example.com'
export BASE_URL='https://auth.example.com'
export APP_MASTER_KEY=$(openssl rand -hex 32)   # 32+ байта, hex или base64
# опционально: APP_MASTER_KEY_ID, TRUSTED_PROXIES, TTL-и, argon-параметры

CGO_ENABLED=0 go build -ldflags='-s -w' -o goauth-server ./cmd/server
./goauth-server   # слушает :8080
```

Первый старт сам создаёт активный ключ подписи RS256 (advisory-lock
в БД — безопасно при нескольких инстансах). Без SMTP писем
регистрация/сброс «отправляются» в лог (log-mailer, безопасно: токены
не логируются) — подключите свой `broker.Mailer` для продакшена.

Программный wiring (как в cmd/server):

```go
db, _ := postgres.Open(ctx, dsn, postgres.PoolConfig{})
kr, _ := crypto.NewKeyring(map[string][]byte{"master": key}, "master") // internal/crypto
svc, _ := broker.NewAuthService(broker.Config{ /* Users: db, Sessions: db, ... */ })
provider, storage, _ := oidc.NewProvider(ctx, oidc.Config{ Issuer: issuer, Broker: svc, /* ... */ })
server, _ := web.New(web.Config{ Broker: svc, Provider: provider, Storage: storage, /* ... */ })
mux := http.NewServeMux(); server.Mount(mux)
```

## Компиляция

Требования: Go 1.26+ (в `go.mod` директива `go 1.26.0` — минимум всей
графы зависимостей задаёт прямой деп `golang.org/x/time v0.16.0`,
требующий `go 1.26.0`; сборка и тесты проверены на локальном toolchain
go1.26.0), для миграций ниже — Atlas CLI и PostgreSQL 14+ (проверено
на 18). Версии juice v1.25.19 и zitadel/oidc v3.51.8 сами требуют
лишь go 1.25, но общий floor поднят x/time: перед bump любой
зависимости проверять `go`-директиву в её `.mod` и синхронно обновлять
`go.mod`.

```bash
# Библиотека целиком: все пакеты, vet, тесты
go build ./...
go vet ./...
go test ./...
make check    # то же одним гейтом: gofmt-check + vet + build + test
              # (на Windows без make — команды выше по отдельности)

# Исполняемый сервер (cmd/server): статический обрезанный бинарь, ~18,1 МБ
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o goauth-server ./cmd/server
./goauth-server   # нужны обязательные env из таблицы ниже + применённая схема БД

# Гоночный режим тестов (ключевые пакеты):
go test -race ./web/... ./oidc/... ./broker/... ./internal/...
```

## Миграции (Atlas, PostgreSQL)

Источник истины по схеме — декларативный `db/schema.sql`; миграции в
`db/migrations/` генерируются Atlas'ом, вручную не пишутся и после
применения не редактируются (правка только новой миграцией через diff).

Подготовка:

```bash
# Две отдельные базы: рабочая и пустая dev (только для вычисления diff)
createdb goauth             # DATABASE_URL
createdb goauth_atlas_dev   # ATLAS_DEV_URL, должна быть пустой и одноразовой

# .env в корне проекта (в .gitignore, в git не попадает; сервер сам .env не читает)
DATABASE_URL=postgres://postgres:***@localhost:5432/goauth?sslmode=disable
ATLAS_DEV_URL=postgres://postgres:***@localhost:5432/goauth_atlas_dev?sslmode=disable

# Atlas CLI: официальный бинарь в PATH или go install ariga.io/atlas/cmd/atlas@latest;
# если бинарь не в PATH — make ATLAS=/path/to/atlas db-diff
set -a; source .env; set +a
```

Рабочий цикл:

```bash
make db-diff          # на ATLAS_DEV_URL -> db/migrations/<timestamp>_*.sql + atlas.sum
                      # СГЕНЕРИРОВАННЫЙ SQL ПРОСМОТРЕТЬ перед коммитом
make db-apply         # на DATABASE_URL -> применяет неприменённые миграции
make db-schema-diff   # живая БД против db/schema.sql: ожидаемо "Schemas are synced"
atlas migrate status --env goauth --config file://db/atlas.hcl --url "$DATABASE_URL"
                      # ожидаемо: Current Version = последняя, Pending Files: 0
```

Изменение схемы: правится только `db/schema.sql` → `make db-diff` (новая
миграция) → ревью SQL → `make db-apply` → `make db-schema-diff` пуст →
коммит `schema.sql` + миграция + `atlas.sum` одним коммитом.

Быстрый первый запуск без Atlas (локально): `psql "$DATABASE_URL" -f
db/schema.sql` создаёт схему `auth` со всеми таблицами сразу. Учтите:
Atlas применённые так миграции не знает, для консистентности предпочитайте
`make db-apply`.

Типичные проблемы:

- `checksum mismatch` после checkout на Windows: файлы миграций обязаны
  быть LF (`.gitattributes`: `*.sql` и `db/migrations/atlas.sum` уже с
  `eol=lf`). Если содержимое не менялось, а только EOL — `atlas migrate
  hash --env goauth --config file://db/atlas.hcl` и закоммитить новый
  `atlas.sum`; если содержимое реально правили — не rehash'ить, нужна
  новая forward-миграция.
- `db-diff`/`db-schema-diff` жалуются на dev-базу: `ATLAS_DEV_URL` должен
  указывать на отдельную пустую одноразовую БД, не на рабочую.
- `db-schema-diff` не пуст после `db-apply`: причину искать в `schema.sql`
  (типы, дефолты, partial-индексы, UNLOGGED) и перегенерировать миграцию
  до коммита; на ещё не боевой чистой базе допустимо пересоздать схему.
- Интеграционные тесты миграциями не являются: отдельный
  `GOAUTH_TEST_DATABASE_URL`, одноразовая БД (пересоздаёт схему `auth`),
  запускать с `-p 1` (см. `docs/TESTING.md`).

## Переменные окружения cmd/server

| Переменная | Обязательна | Дефолт | Смысл |
|---|---|---|---|
| `DATABASE_URL` | да | — | DSN PostgreSQL |
| `ISSUER` | да | — | issuer OIDC (только https) |
| `BASE_URL` | да | — | абсолютный URL приложения (ссылки писем) |
| `APP_MASTER_KEY` | да | — | мастер-ключ конвертов (hex/base64, ≥32 байт) |
| `APP_MASTER_KEY_ID` | нет | `master` | id активного ключа keyring |
| `ACCESS_TTL` | нет | `15m` | TTL access-токена (окно отзыва) |
| `REFRESH_TTL` | нет | `720h` | TTL refresh (30 дней) |
| `REFRESH_GRACE` | нет | `10s` | grace повторного использования refresh |
| `SESSION_ABSOLUTE_TTL` | нет | `24h` | абсолютный TTL сессии |
| `SESSION_IDLE_TTL` | нет | `12h` | idle-таймаут сессии |
| `TRUSTED_PROXIES` | нет | пусто | IP/CIDR через запятую для X-Forwarded-For |
| `TELEGRAM_BOT_TOKEN` | нет | пусто | резервируется (endpoint логина ещё не смонтирован) |
| `TOTP_ISSUER` | нет | `goauth` | issuer в otpauth-URI |
| `ARGON_MEMORY_KIB` / `ARGON_ITERATIONS` / `ARGON_PARALLELISM` | нет | 19456/2/1 | параметры argon2id |
| `PASSWORD_SEMAPHORE_CAP` | нет | `2` | предел параллельных хэширований |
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
  рестарт); pending-TOTP логины между шагами 1 и 2 живут в памяти
  процесса (TTL 5 минут — рестарт = повторный вход).

## Разработка

```bash
make check            # gofmt + vet + build + test
go test -race ./...
GOAUTH_TEST_DATABASE_URL=... go test -tags integration ./store/... ./oidc/...
```

52 модуля в графе зависимостей (`go list -m all`). Go 1.26+ (директива
`go 1.26.0`, минимум задан `golang.org/x/time v0.16.0`; проверено на toolchain go1.26.0).
