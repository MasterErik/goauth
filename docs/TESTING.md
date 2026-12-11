# Тестирование goauth

Статус: этап 6. Гейты, интеграционный запуск и честные оговорки.

## Гейты (pre-commit / CI)

```bash
gofmt -l .                    # пусто
go vet ./...                  # 0 предупреждений
go build ./...
go test -count=1 ./...        # все unit-пакеты
go test -race -count=1 ./...  # минимум: web, oidc, broker, internal, cmd
```

`make check` = fmt-check + vet + build + test.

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
- Coverage по состоянию этапа 6: `web` ~64%, `oidc` ~73%; `broker`
  и `internal/*` — выше (см. отчёты фаз). Порог 90% из AGENTS.md для
  полного `internal/` пока не достигнут всей суммой — известный долг,
  приоритет — ветки безопасности покрыты.

## Интеграционные тесты (тег `integration`)

Поднимают реальный PostgreSQL по DSN из окружения (секрет только в env,
в файлах его нет):

```bash
GOAUTH_TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/goauth_test?sslmode=disable' \
  go test -tags integration -count=1 -p 1 ./store/... ./oidc/...
```

- `-p 1` обязателен при нескольких пакетах: оба пересоздают схему `auth`
  в одной тестовой БД (DROP SCHEMA ... CASCADE), параллельный запуск
  ломает друг друга.
- Схема накатывается из `db/schema.sql` при старте каждого пакета.
- Включают рестарт-тесты OIDC (персистентность runtime-состояния:
  pending auth-request, refresh-мета, tombstone кода).
- Throwaway-стенд: `initdb` scratch-кластера (trust, случайный порт),
  БД `goauth_test`, после прогона кластер останавливается и удаляется;
  пароли/DSN в файлы не пишутся.

## E2E (тег `e2e`)

Полный цикл login → token → refresh → logout с запуском приложения —
билд-тег `//go:build e2e`, запускает только главный планировщик один раз
за фазу (`go test -tags e2e ./...`). Исполнители/суб-агенты E2E не
запускают.

## Conformance Suite (честная оговорка)

OIDC Conformance Suite (openid.net) локально НЕ запускался на этапах
5–6: стенда/окружения для него нет. Компенсация: собственные тесты
discovery (issuer/endpoints/RS256/S256), JWKS (без приватных
компонентов), authorization-code+PKCE флоу, refresh-ротация/reuse,
introspection, TOTP amr. Запуск Suite остаётся TODO до появления
публичного стенда.

## Известные не-запуски

- `go test -race` не прогонялся для полного `./...` одним вызовом
  (время); прогнаны все пакеты с собственными конкурентными путями:
  web, oidc, broker, internal/*, cmd/server, а также
  `-race -tags integration ./store/postgres`.
- `make` в окружении воркера отсутствовал — команды go запускались
  напрямую, эквивалентно целям Makefile.
