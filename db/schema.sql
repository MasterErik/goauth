-- Декларативная схема БД goauth (desired state для Atlas, см. db/atlas.hcl).
-- Все таблицы — только в схеме auth. PK везде: id BIGINT GENERATED ALWAYS
-- AS IDENTITY; наружу отдаются только sub / client_id / kid.
-- updated_at обновляют SQL-мапперы store/postgres; триггеров нет.
-- Пароли и токены в открытом виде не хранятся — только PHC-хэши и хэши токенов.

CREATE SCHEMA IF NOT EXISTS auth;

-- Пользователи. email_normalized и password_hash nullable: federated-only
-- аккаунты могут не иметь локального email/пароля.
CREATE TABLE auth.users (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY,
    sub                 TEXT        NOT NULL,
    email_normalized    TEXT,
    email_verified      BOOLEAN     NOT NULL DEFAULT FALSE,
    password_hash       TEXT,
    totp_secret_enc     BYTEA,
    totp_enabled        BOOLEAN     NOT NULL DEFAULT FALSE,
    totp_last_timestep  BIGINT      NOT NULL DEFAULT 0,
    totp_failed_attempts INTEGER    NOT NULL DEFAULT 0,
    totp_locked_until   TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at          TIMESTAMPTZ,
    CONSTRAINT pk_users PRIMARY KEY (id),
    CONSTRAINT uq_users_sub UNIQUE (sub),
    CONSTRAINT ck_users_totp_last_timestep_nonnegative
        CHECK (totp_last_timestep >= 0),
    CONSTRAINT ck_users_totp_failed_attempts_nonnegative
        CHECK (totp_failed_attempts >= 0)
);

-- Один активный аккаунт на нормализованный email; удалённые (soft) не участвуют.
CREATE UNIQUE INDEX uq_users_email_normalized_active
    ON auth.users (email_normalized)
    WHERE deleted_at IS NULL AND email_normalized IS NOT NULL;

-- Публичные клиенты OIDC (confidential/public различаются позже, на уровне приложения).
CREATE TABLE auth.clients (
    id                          BIGINT GENERATED ALWAYS AS IDENTITY,
    client_id                   TEXT        NOT NULL,
    redirect_uris               TEXT[]      NOT NULL DEFAULT '{}'::text[],
    post_logout_redirect_uris   TEXT[]      NOT NULL DEFAULT '{}'::text[],
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_clients PRIMARY KEY (id),
    CONSTRAINT uq_clients_client_id UNIQUE (client_id)
);

-- Ключи подписи JWT. public_key — PEM-текст; private_key_enc — AES-GCM
-- конверт (version|key_id|nonce|ct, AAD=таблица|колонка|id).
CREATE TABLE auth.signing_keys (
    id              BIGINT GENERATED ALWAYS AS IDENTITY,
    kid             TEXT        NOT NULL,
    alg             TEXT        NOT NULL DEFAULT 'RS256',
    status          TEXT        NOT NULL,
    not_before      TIMESTAMPTZ NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    public_key      TEXT        NOT NULL,
    private_key_enc BYTEA       NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_signing_keys PRIMARY KEY (id),
    CONSTRAINT uq_signing_keys_kid UNIQUE (kid),
    CONSTRAINT ck_signing_keys_alg
        CHECK (alg IN ('RS256', 'ES256', 'PS256')),
    CONSTRAINT ck_signing_keys_status
        CHECK (status IN ('active', 'retired')),
    CONSTRAINT ck_signing_keys_expires_after_not_before
        CHECK (expires_at > not_before)
);

-- Активный ключ подписи ровно один (ActiveSigningKey); retired ключи
-- остаются доступными для верификации по kid до expires_at.
CREATE UNIQUE INDEX uq_signing_keys_one_active
    ON auth.signing_keys (status)
    WHERE status = 'active';

-- Stateful-сессии: в БД только хэш id cookie, наружу — непрозрачный sub.
CREATE TABLE auth.sessions (
    id           BIGINT GENERATED ALWAYS AS IDENTITY,
    id_hash      BYTEA       NOT NULL,
    sub          TEXT        NOT NULL,
    auth_time    TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_sessions PRIMARY KEY (id),
    CONSTRAINT uq_sessions_id_hash UNIQUE (id_hash),
    CONSTRAINT fk_sessions_users
        FOREIGN KEY (sub) REFERENCES auth.users (sub) ON DELETE CASCADE,
    CONSTRAINT ck_sessions_expires_after_auth
        CHECK (expires_at > auth_time)
);
CREATE INDEX idx_sessions_sub ON auth.sessions (sub);
CREATE INDEX idx_sessions_expires_at ON auth.sessions (expires_at);

-- Refresh-токены: только хэш; семья (family_id) — цепочка ротаций одного
-- логина, grace_until — окно повторного использования после ротации (10с).
-- Отозванные строки не удаляются до expires_at (детект reuse).
CREATE TABLE auth.refresh_tokens (
    id              BIGINT GENERATED ALWAYS AS IDENTITY,
    family_id       TEXT        NOT NULL,
    user_id         BIGINT      NOT NULL,
    token_hash      BYTEA       NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    replaced_by_id  BIGINT,
    grace_until     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_refresh_tokens PRIMARY KEY (id),
    CONSTRAINT uq_refresh_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_refresh_tokens_users
        FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE,
    CONSTRAINT fk_refresh_tokens_replaced_by
        FOREIGN KEY (replaced_by_id) REFERENCES auth.refresh_tokens (id)
        ON DELETE SET NULL,
    CONSTRAINT ck_refresh_tokens_expires_after_created
        CHECK (expires_at > created_at),
    CONSTRAINT ck_refresh_tokens_grace_until_lte_expires_at
        CHECK (grace_until IS NULL OR grace_until <= expires_at)
);
CREATE INDEX idx_refresh_tokens_user_id ON auth.refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_family_id ON auth.refresh_tokens (family_id);
CREATE INDEX idx_refresh_tokens_replaced_by_id
    ON auth.refresh_tokens (replaced_by_id);
CREATE INDEX idx_refresh_tokens_expires_at ON auth.refresh_tokens (expires_at);

-- Одноразовые токены email: подтверждение адреса и сброс пароля.
CREATE TABLE auth.email_tokens (
    id          BIGINT GENERATED ALWAYS AS IDENTITY,
    token_hash  BYTEA       NOT NULL,
    kind        TEXT        NOT NULL,
    user_id     BIGINT      NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_email_tokens PRIMARY KEY (id),
    CONSTRAINT uq_email_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_email_tokens_users
        FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE,
    CONSTRAINT ck_email_tokens_kind
        CHECK (kind IN ('confirm_email', 'password_reset')),
    CONSTRAINT ck_email_tokens_expires_after_created
        CHECK (expires_at > created_at)
);
CREATE INDEX idx_email_tokens_user_id ON auth.email_tokens (user_id);
CREATE INDEX idx_email_tokens_expires_at ON auth.email_tokens (expires_at);

-- Коды авторизации OP: только хэш кода, TTL не более 60 секунд, одноразовые;
-- повторное использование => отзыв семьи refresh (логика — в oidc/broker).
CREATE TABLE auth.oauth_codes (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY,
    code_hash           BYTEA       NOT NULL,
    client_id           TEXT        NOT NULL,
    sub                 TEXT        NOT NULL,
    redirect_uri        TEXT        NOT NULL,
    code_challenge      TEXT,
    code_challenge_method TEXT,
    nonce               TEXT,
    scope               TEXT        NOT NULL DEFAULT '',
    auth_time           TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ,
    family_id           TEXT        NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_oauth_codes PRIMARY KEY (id),
    CONSTRAINT uq_oauth_codes_code_hash UNIQUE (code_hash),
    CONSTRAINT fk_oauth_codes_clients
        FOREIGN KEY (client_id) REFERENCES auth.clients (client_id)
        ON DELETE CASCADE,
    CONSTRAINT fk_oauth_codes_users
        FOREIGN KEY (sub) REFERENCES auth.users (sub) ON DELETE CASCADE,
    CONSTRAINT ck_oauth_codes_challenge_method
        CHECK (code_challenge_method IS NULL
               OR code_challenge_method IN ('plain', 'S256')),
    CONSTRAINT ck_oauth_codes_ttl_60s
        CHECK (expires_at > auth_time
               AND expires_at <= auth_time + INTERVAL '60 seconds')
);
CREATE INDEX idx_oauth_codes_client_id ON auth.oauth_codes (client_id);
CREATE INDEX idx_oauth_codes_sub ON auth.oauth_codes (sub);
CREATE INDEX idx_oauth_codes_expires_at ON auth.oauth_codes (expires_at);

-- Персистентное runtime-состояние OP-адаптера (этап 6): pending
-- auth-requests, меты refresh/access-токенов, tombstones использованных
-- кодов. payload — JSON без секретов (сырые токены/коды хранению в БД
-- не подлежат, ключ строки — hash). Логическая (не UNLOGGED) таблица:
-- состояние обязано переживать рестарт, включая crash.
CREATE TABLE auth.oidc_runtime_states (
    id          BIGINT GENERATED ALWAYS AS IDENTITY,
    kind        TEXT        NOT NULL,
    state_key   TEXT        NOT NULL,
    subject     TEXT,
    family_id   TEXT,
    payload     JSONB       NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_oidc_runtime_states PRIMARY KEY (id),
    CONSTRAINT uq_oidc_runtime_states_kind_key UNIQUE (kind, state_key),
    CONSTRAINT ck_oidc_runtime_states_kind
        CHECK (kind IN ('auth_request', 'refresh_meta', 'access_meta',
                        'used_code'))
);
CREATE INDEX idx_oidc_runtime_states_expires_at
    ON auth.oidc_runtime_states (expires_at);
CREATE INDEX idx_oidc_runtime_states_subject
    ON auth.oidc_runtime_states (subject) WHERE subject IS NOT NULL;
CREATE INDEX idx_oidc_runtime_states_family_id
    ON auth.oidc_runtime_states (family_id) WHERE family_id IS NOT NULL;

-- Линковка локального пользователя с upstream-идентичностью провайдера.
CREATE TABLE auth.federated_identities (
    id         BIGINT GENERATED ALWAYS AS IDENTITY,
    user_id    BIGINT      NOT NULL,
    provider   TEXT        NOT NULL,
    subject    TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_federated_identities PRIMARY KEY (id),
    CONSTRAINT uq_federated_identities_provider_subject
        UNIQUE (provider, subject),
    CONSTRAINT fk_federated_identities_users
        FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE
);
CREATE INDEX idx_federated_identities_user_id
    ON auth.federated_identities (user_id);

-- Резервные (backup) коды TOTP: только хэши, одноразовые (used_at).
CREATE TABLE auth.totp_backup_codes (
    id         BIGINT GENERATED ALWAYS AS IDENTITY,
    user_id    BIGINT      NOT NULL,
    code_hash  BYTEA       NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_totp_backup_codes PRIMARY KEY (id),
    CONSTRAINT uq_totp_backup_codes_code_hash UNIQUE (code_hash),
    CONSTRAINT fk_totp_backup_codes_users
        FOREIGN KEY (user_id) REFERENCES auth.users (id) ON DELETE CASCADE
);
CREATE INDEX idx_totp_backup_codes_user_id
    ON auth.totp_backup_codes (user_id);

-- Эфемерные состояния authorize-флоу (state/nonce/PKCE на стороне OP):
-- только хэш state, короткое окно жизни, одноразовое погашение.
-- UNLOGGED: данные восстановимы, переживать краш не обязаны.
CREATE UNLOGGED TABLE auth.oauth_ephemeral_states (
    id              BIGINT GENERATED ALWAYS AS IDENTITY,
    state_hash      BYTEA       NOT NULL,
    client_id       TEXT        NOT NULL,
    redirect_uri    TEXT        NOT NULL,
    code_challenge  TEXT,
    nonce           TEXT,
    scope           TEXT        NOT NULL DEFAULT '',
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT pk_oauth_ephemeral_states PRIMARY KEY (id),
    CONSTRAINT uq_oauth_ephemeral_states_state_hash UNIQUE (state_hash),
    CONSTRAINT fk_oauth_ephemeral_states_clients
        FOREIGN KEY (client_id) REFERENCES auth.clients (client_id)
        ON DELETE CASCADE,
    CONSTRAINT ck_oauth_ephemeral_states_expires_after_created
        CHECK (expires_at > created_at)
);
CREATE INDEX idx_oauth_ephemeral_states_client_id
    ON auth.oauth_ephemeral_states (client_id);
CREATE INDEX idx_oauth_ephemeral_states_expires_at
    ON auth.oauth_ephemeral_states (expires_at);
