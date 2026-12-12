// Atlas-окружение goauth: источник истины — db/schema.hcl (декларативная
// схема); db/schema.sql — сгенерированный артефакт из schema.hcl и вручную
// не редактируется. Миграции генерируются в db/migrations (atlas migrate
// diff против отдельной пустой dev-БД, --dev-url задаётся в Makefile из env).
env "goauth" {
  src = "file://db/schema.hcl"

  migration {
    dir = "file://db/migrations"
  }
}
