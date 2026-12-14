# Тестирование goauth

Статус: пост-аудит (D1b завершён). Гейты, интеграционный запуск и честные оговорки.

## Гейты (pre-commit / CI)

```bash
gofmt -l .                    # пусто
go vet ./...                  # 0 предупреждений
go build ./...
go test -count=1 ./...        # все unit-пакеты
```

`make check` = fmt-check + vet + build + test + db-validate + db-schema-drift;
на Windows без make — команды выше напрямую (плюс `atlas migrate validate
--env goauth --config file://db/atlas.hcl`).

### Гейт дрейфа db/schema.sql (`db-schema-drift`)

- `db/schema.hcl` — источник истины; `db/schema.sql` — сгенерированный
  артефакт (`make db-schema-sql`), руками не редактируется.
- Цель `make db-schema-drift` регенерирует схему во временный файл и
  сравнивает её с коммитнутым `db/schema.sql`; непустой diff = ошибка
  (лечится `make db-schema-sql`).
- Для работы цели нужна отдельная пустая dev-БД: env `ATLAS_DEV_URL`.
  Без него цель печатает предупреждение в stderr и пропускает проверку —
  `check` остаётся runnable без dev-БД.
- Merge-гейт оркестратора/CI обязан выставлять `ATLAS_DEV_URL`, чтобы
  drift-проверка выполнялась, а не пропускалась.

`go test -race ./...` на текущем Windows-хосте падает по среде, а не по
коду: ThreadSanitizer не может выделить память
(`ERROR: ThreadSanitizer failed to allocate ... (error code: 87)`) на
любом пакете, включая тривиальные. Это ограничение окружения (TSan на
этой машине), не дефект кода; race-детект гоняется на CI/других хостах.

## Unit-тесты

- Каждый пакет — table-driven где уместно; фейк-хранилища
  (`oidc`/`web` тесты) реализуют те же инварианты, что и postgres
  (family+grace, атомарное погашение кодов), без БД.
- `web`: полный цикл register→confirm(письмо-перехват)→login→profile→
  logout, 2FA-прерывание, сброс/смена пароля, headers/CSP/no-store,
  rate-limit ключи (IP и client_id), idle+touch сессии, MaxBytesReader:
  413 на oversized POST своих страниц и `/oauth/token` (middleware-
  парсинг формы); прочие OP-endpoints zitadel на непарсящуюся форму
  отдают свои 400.
- `cmd/server`: unit-тесты loadConfig (обязательные переменные,
  дефолты, hex/base64 master-key, невалидные значения, fail-fast).
- `store/postgres`: `TestMappersCompile` проверяет компиляцию всех
  XML-мапперов и резолв 53 statement ID; `TestMapErr` /
  `TestInstanceConfigUniqueDriver` покрывают маппинг ошибок PostgreSQL.
- Пост-аудит unit-покрытие: `oidc/cleanup_test.go` (троттлинг ленивой
  очистки `maybeCleanupRuntime`), `oidc/oidc_test.go` (`TestAuthCodeGraceWindowAndConcurrentSubmit`,
  `TestRevokeTokenRawRefreshClientCheck`, валидация `EnvelopeKeyring`),
  `broker/oauth2_test.go` (JWKS RSA >= 2048 бит, `azp` при multi-`aud`,
  `iss` при `OIDC=true`, `HTTPClient`).
- Базовый замер coverage (`go test -cover ./...`, без тегов, этап 6):
  `internal/crypto` 96.2%, `internal/totp` 95.8%, `internal/ratelimit`
  82.2%, `broker` 76.7%, `oidc` 68.5%, `web` 64.6%, `cmd/server` 50.6%;
  `store` — 0.0% (только интерфейсы/модели), `store/postgres` — 3.1%
  (реализация почти целиком под тегом `integration`). Долг против
  порога 90% из AGENTS.md на `internal/` — известный, приоритет —
  ветки безопасности покрыты.

## Интеграционные тесты (тег `integration`)

Поднимают реальный PostgreSQL по DSN из окружения (секрет только в env,
в файлах его нет). DSN-переменные:

- `GOAUTH_TEST_DATABASE_URL` — `store/postgres` и `oidc` (пересоздают
  схему `auth`, поэтому строго `-p 1`);
- `GOAUTH_TEST_BROKER_DATABASE_URL` — интеграционные тесты `broker`
  (`broker/integration_test.go`);

- `GOAUTH_E2E_DATABASE_URL` — e2e (`cmd/server/e2e_test.go`, см. ниже).

```bash
GOAUTH_TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/goauth_test?sslmode=disable' \
  go test -tags integration -count=1 -p 1 ./store/... ./oidc/...
GOAUTH_TEST_BROKER_DATABASE_URL='postgres://user@127.0.0.1:5432/goauth_test?sslmode=disable' \
  go test -tags integration -count=1 ./broker/...
```

- `-p 1` обязателен при нескольких пакетах: оба пересоздают схему `auth`
  в одной тестовой БД (DROP SCHEMA ... CASCADE), параллельный запуск
  ломает друг друга.
- Схема накатывается из `db/schema.sql` при старте каждого пакета.
- Включают рестарт-тесты OIDC (персистентность runtime-состояния:
  pending auth-request, refresh-мета, tombstone кода), а также тесты
  `store/postgres/integration_test.go` (`TestTxRollbackResetPasswordAndBackupCodes`,
  `TestEnsureActiveSigningKeyRetiresExpired`, `TestCleanupExpiredEmailTokens`,
  `TestMapErrConstraints`) и `broker/integration_test.go`.
- Throwaway-стенд: `initdb` scratch-кластера (trust, случайный порт),
  БД `goauth_test`, после прогона кластер останавливается и удаляется;
  пароли/DSN в файлы не пишутся.

## E2E (тег `e2e`)

`cmd/server/e2e_test.go` и `cmd/server/e2e_fidelity_test.go` (`//go:build e2e`)
поднимают полный стек: реальный PostgreSQL + broker + zitadel OP + web на
эфемерном https-листенере — и проверяют end-to-end: login → token →
refresh → logout, `typ=JWT` access-токена, `no-store` на `/oauth/token`,
`iss`/`aud` из конфига, непрозрачный `sub`, не совпадающий с числовым
`users.id`, а также upstream UserInfo/plain OAuth2, ротацию JWKS,
`access_denied` и рестарт OP при pending TOTP. Нужен DSN:

```bash
GOAUTH_E2E_DATABASE_URL='postgres://user@127.0.0.1:5432/goauth_test?sslmode=disable' \
  go test -tags e2e ./cmd/server/...
```

Запускает только главный планировщик один раз за фазу. Исполнители/
суб-агенты E2E не запускают.

## Conformance Suite (честная оговорка)

OIDC Conformance Suite (openid.net) локально НЕ запускался на этапах
5–6: стенда/окружения для него нет. Компенсация: собственные тесты
discovery (issuer/endpoints/RS256/S256), JWKS (без приватных
компонентов), authorization-code+PKCE флоу, refresh-ротация/reuse,
introspection, TOTP amr. Запуск Suite остаётся TODO до появления
публичного стенда.

## Известные не-запуски

- `go test -race` на текущем Windows-хосте не выполняется (TSan
  error code 87 — среда, см. раздел «Гейты»); прогнаны вручную пакеты с
  собственными конкурентными путями на других машинах в прошлых фазах,
  а также `-race -tags integration ./store/postgres` там же.
- `make` в окружении воркера отсутствовал — команды go запускались
  напрямую, эквивалентно целям Makefile.
