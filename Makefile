GO ?= go
ATLAS ?= atlas
DATABASE_URL ?=
ATLAS_DEV_URL ?=

.PHONY: check fmt-check vet build test test-race db-diff db-apply db-schema-diff

check: fmt-check vet build test

fmt-check:
	@files=$$(gofmt -l broker oidc web store internal cmd); \
	if [ -n "$$files" ]; then echo "gofmt: неформатированные файлы: $$files" >&2; exit 1; fi

vet:
	$(GO) vet ./...

build:
	$(GO) build ./...

test:
	$(GO) test ./...

test-race:
	$(GO) test -race ./...

# Atlas: diff мигрирует декларативную схему db/schema.sql на отдельной
# пустой dev-БД (ATLAS_DEV_URL) и генерирует миграцию в db/migrations.
db-diff:
	@test -n "$(ATLAS_DEV_URL)" || { echo "ATLAS_DEV_URL не задан: нужна отдельная пустая dev-БД" >&2; exit 1; }
	$(ATLAS) migrate diff init_auth --env goauth --config file://db/atlas.hcl --dev-url "$(ATLAS_DEV_URL)"

db-apply:
	@test -n "$(DATABASE_URL)" || { echo "DATABASE_URL не задан" >&2; exit 1; }
	$(ATLAS) migrate apply --env goauth --config file://db/atlas.hcl --url "$(DATABASE_URL)"

# Сверка живой БД с декларативной схемой: после db-apply дифф должен быть пуст.
db-schema-diff:
	@test -n "$(DATABASE_URL)" || { echo "DATABASE_URL не задан" >&2; exit 1; }
	@test -n "$(ATLAS_DEV_URL)" || { echo "ATLAS_DEV_URL не задан: нужна отдельная пустая dev-БД" >&2; exit 1; }
	$(ATLAS) schema diff --from "$(DATABASE_URL)" --to file://db/schema.sql --dev-url "$(ATLAS_DEV_URL)" --schema auth
