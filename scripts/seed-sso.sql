-- scripts/seed-sso.sql — перенос SSO-пользователей (subject, email) между
-- базами одного PG-кластера без dblink, двумя шагами через psql.
--
-- Пользователи создаются с password_hash = NULL (вход только федеративный),
-- sub = upstream subject (семантика SubjectAsLocalSub). Скрипт идемпотентен:
-- повторный запуск ничего не меняет (ON CONFLICT DO NOTHING).
-- Никаких хешей паролей скрипт не содержит и не пишет.
--
-- Шаг 1 (экспорт из БД-источника; backslash-copy на стороне клиента):
--   psql "$SRC_DATABASE_URL" -X \
--     -c "\copy (SELECT sub, email_normalized FROM auth.users WHERE deleted_at IS NULL AND sub IS NOT NULL) TO 'sso_user.csv' WITH (FORMAT csv)"
--
-- Шаг 2 (импорт в БД-приёмник; провайдер задаётся переменной psql):
--   psql "$DST_DATABASE_URL" -X -v provider=google -f scripts/seed-sso.sql
--   (csv-файл должен лежать в рабочей директории запуска psql;
--    :provider — идентификатор провайдера в auth.federated_identities)

CREATE TEMP TABLE sso_user (subject text, email text);

\copy sso_user FROM 'sso_user.csv' WITH (FORMAT csv)

BEGIN;

-- Локальный аккаунт без пароля: sub = upstream subject, email_verified
-- сознательно false (email от источника не доверенный для линковки).
INSERT INTO auth.users (sub, email_normalized, email_verified, password_hash)
SELECT s.subject, NULLIF(trim(s.email), ''), false, NULL
FROM sso_user s
WHERE s.subject <> ''
ON CONFLICT (sub) DO NOTHING;

-- Федеративный биндинг: (provider, subject) -> созданный/существующий пользователь.
INSERT INTO auth.federated_identities (user_id, provider, subject)
SELECT u.id, :'provider', s.subject
FROM sso_user s
JOIN auth.users u ON u.sub = s.subject
WHERE s.subject <> ''
ON CONFLICT (provider, subject) DO NOTHING;

COMMIT;
