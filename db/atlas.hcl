// Atlas-окружение goauth: декларативная схема — db/schema.sql,
// миграции генерируются в db/migrations (atlas migrate diff против
// отдельной пустой dev-БД, --dev-url задаётся в Makefile из env).
env "goauth" {
  src = "file://db/schema.sql"

  migration {
    dir = "file://db/migrations"
  }
}
