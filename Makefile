GO ?= go
ATLAS ?= atlas
DATABASE_URL ?=
ATLAS_DEV_URL ?=
MIGRATION_NAME ?= change
INSPECT_OUT ?= $(or $(TMPDIR),/tmp)/goauth-inspect.sql
MIGCHECK_DIR ?= $(CURDIR)/.hermes/tmp/migcheck

DOCKER_IMAGE ?= goauth:local
DOCKER_PLATFORMS ?= linux/amd64,linux/arm64
DOCKER_ARCHIVE ?= dist/goauth-image.tar.gz
ENV_FILE ?= .env

.PHONY: check fmt-check vet build test test-race db-diff db-apply db-schema-diff db-status db-clean-schema db-reset db-init db-inspect db-schema-sql db-schema-drift db-diff-dry db-validate db-verify docker-build docker-buildx docker-save docker-check-env

check: fmt-check vet build test db-validate db-schema-drift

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
	$(ATLAS) migrate diff "$(MIGRATION_NAME)" --env goauth --config file://db/atlas.hcl --dev-url "$(ATLAS_DEV_URL)"

db-apply:
	@test -n "$(DATABASE_URL)" || { echo "DATABASE_URL не задан" >&2; exit 1; }
	$(ATLAS) migrate apply --env goauth --config file://db/atlas.hcl --url "$(DATABASE_URL)"

# Сверка живой БД с декларативной схемой: после db-apply дифф должен быть пуст.
db-schema-diff:
	@test -n "$(DATABASE_URL)" || { echo "DATABASE_URL не задан" >&2; exit 1; }
	@test -n "$(ATLAS_DEV_URL)" || { echo "ATLAS_DEV_URL не задан: нужна отдельная пустая dev-БД" >&2; exit 1; }
	$(ATLAS) schema diff --from "$(DATABASE_URL)" --to file://db/schema.sql --dev-url "$(ATLAS_DEV_URL)" --schema auth --exclude "atlas_schema_revisions.*"

# Статус применённых миграций на рабочей БД: ожидаемо Current Version = последняя, Pending Files: 0.
db-status:
	@test -n "$(DATABASE_URL)" || { echo "DATABASE_URL не задан" >&2; exit 1; }
	$(ATLAS) migrate status --env goauth --config file://db/atlas.hcl --url "$(DATABASE_URL)"

# Внутренняя проверка: деструктивные цели разрешены только для *_test / *_atlas_dev
# баз (или при GOAUTH_ALLOW_DESTRUCTIVE=yes). Имя базы берём с самого сервера,
# а не из DSN-строки — psql "select current_database()".
define destructive_guard
	dbname=$$(psql "$(DATABASE_URL)" -Atc "select current_database()" | tr -d '\r\n') || exit 1; \
	case "$$dbname" in \
	  *_test|*_atlas_dev) ;; \
	  *) if [ "$$GOAUTH_ALLOW_DESTRUCTIVE" != "yes" ]; then \
	       echo "ОТКАЗ: база '$$dbname' не оканчивается на _test/_atlas_dev; для сброса рабочей БД задайте GOAUTH_ALLOW_DESTRUCTIVE=yes" >&2; \
	       exit 1; \
	     fi ;; \
	esac
endef

# Очистка: дропает схему auth И журнал ревизий Atlas (atlas_schema_revisions).
# Журнал живёт в ОТДЕЛЬНОЙ схеме atlas_schema_revisions — если дропнуть только
# auth, последующий db-apply считает миграции уже применёнными и схему не создаст.
db-clean-schema:
	@test -n "$(DATABASE_URL)" || { echo "DATABASE_URL не задан" >&2; exit 1; }
	@$(destructive_guard)
	psql "$(DATABASE_URL)" -c 'DROP SCHEMA IF EXISTS auth CASCADE'
	psql "$(DATABASE_URL)" -c 'DROP SCHEMA IF EXISTS atlas_schema_revisions CASCADE'

# Полный сброс рабочей БД: очистка (обе схемы) + повторное применение миграций.
db-reset: db-clean-schema
	@$(MAKE) db-apply

# Применение миграций + сверка живой схемы с db/schema.sql.
# Примечание: сами базы (goauth, goauth_atlas_dev, goauth_test) создаёт
# оператор один раз (createdb, см. README «Миграции») — это работа с
# окружением, а не с репозиторием.
db-init: db-apply db-verify

# Read-only dump живой схемы (только чтение, БД не изменяется).
db-inspect:
	@test -n "$(DATABASE_URL)" || { echo "DATABASE_URL не задан" >&2; exit 1; }
	@mkdir -p "$(dir $(INSPECT_OUT))"
	$(ATLAS) schema inspect --url "$(DATABASE_URL)" --schema auth --format '{{ sql . }}' > "$(INSPECT_OUT)"
	@echo "schema dump: $(INSPECT_OUT)"

# Перегенерация db/schema.sql из db/schema.hcl (только чтение HCL и dev-БД).
# Повторный запуск не должен менять файл.
db-schema-sql:
	@test -n "$(ATLAS_DEV_URL)" || { echo "ATLAS_DEV_URL не задан: нужна отдельная пустая dev-БД" >&2; exit 1; }
	@printf '%s\n' '-- СГЕНЕРИРОВАНО из db/schema.hcl (atlas schema inspect). Не редактировать вручную.' > db/schema.sql
	$(ATLAS) schema inspect --url "file://db/schema.hcl" --schema auth --dev-url "$(ATLAS_DEV_URL)" --format '{{ sql . }}' >> db/schema.sql

DRIFT_OUT ?= $(CURDIR)/.hermes/tmp/schema-drift.sql

# Гейт дрейфа: db/schema.sql (коммитнутый артефакт) должен совпадать с fresh-выводом.
# Без ATLAS_DEV_URL — предупреждение и пропуск (check остаётся runnable без dev-БД).
db-schema-drift:
	@if [ -z "$(ATLAS_DEV_URL)" ]; then \
		echo "ATLAS_DEV_URL не задан: проверка дрейфа db/schema.sql пропущена" >&2; \
	else \
		mkdir -p "$(dir $(DRIFT_OUT))"; \
		printf '%s\n' '-- СГЕНЕРИРОВАНО из db/schema.hcl (atlas schema inspect). Не редактировать вручную.' > "$(DRIFT_OUT)"; \
		$(ATLAS) schema inspect --url "file://db/schema.hcl" --schema auth --dev-url "$(ATLAS_DEV_URL)" --format '{{ sql . }}' >> "$(DRIFT_OUT)" || { rm -f "$(DRIFT_OUT)"; exit 1; }; \
		if diff -u db/schema.sql "$(DRIFT_OUT)" > /dev/null; then \
			echo "db/schema.sql: дрейфа нет"; \
		else \
			echo "db/schema.sql: обнаружен дрейф с db/schema.hcl — запусти make db-schema-sql" >&2; \
			rm -f "$(DRIFT_OUT)"; exit 1; \
		fi; \
		rm -f "$(DRIFT_OUT)"; \
	fi

# Пробная генерация миграции во временную копию db/migrations: репозиторий не изменяется.
db-diff-dry:
	@test -n "$(ATLAS_DEV_URL)" || { echo "ATLAS_DEV_URL не задан: нужна отдельная пустая dev-БД" >&2; exit 1; }
	rm -rf "$(MIGCHECK_DIR)"
	@mkdir -p "$(MIGCHECK_DIR)"
	cp -r db/migrations/. "$(MIGCHECK_DIR)"/
	$(ATLAS) migrate diff probe --dir "file://$(MIGCHECK_DIR)" --to "file://db/schema.hcl" --dev-url "$(ATLAS_DEV_URL)"
	rm -rf "$(MIGCHECK_DIR)"

# Валидация журнала миграций Atlas без БД.
db-validate:
	$(ATLAS) migrate validate --env goauth --config file://db/atlas.hcl

# Только чтение: дамп живой схемы, сверка с декларативной, статус миграций.
db-verify: db-inspect db-schema-diff db-status

# Docker-сборка, экспорт архива для переноса и проверка внешнего .env.
docker-build:
	@commit=$$(git rev-parse --short HEAD 2>/dev/null || echo dev); \
	docker build --build-arg BUILD_COMMIT="$$commit" -t "$(DOCKER_IMAGE)" .

docker-buildx:
	@commit=$$(git rev-parse --short HEAD 2>/dev/null || echo dev); \
	docker buildx build --platform "$(DOCKER_PLATFORMS)" --build-arg BUILD_COMMIT="$$commit" -t "$(DOCKER_IMAGE)" .

docker-save:
	@mkdir -p "$(dir $(DOCKER_ARCHIVE))"
	docker save "$(DOCKER_IMAGE)" | gzip -c > "$(DOCKER_ARCHIVE)"
	@echo "saved: $(DOCKER_ARCHIVE)"

docker-check-env:
	@test -f "$(ENV_FILE)" || { echo "ENV_FILE=$(ENV_FILE) не найден" >&2; exit 1; }
	docker run --rm --env-file "$(ENV_FILE)" "$(DOCKER_IMAGE)" -check-config
