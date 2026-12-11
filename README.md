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

Секреты передаются только через env; в репозитории — лишь
`.env.example` без значений.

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

51 модуль в графе зависимостей (`go list -m all`). Go 1.25+.
