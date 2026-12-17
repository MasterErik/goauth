-- СГЕНЕРИРОВАНО из db/schema.hcl (atlas schema inspect). Не редактировать вручную.
-- Add new schema named "auth"
CREATE SCHEMA "auth";
-- Create "oidc_runtime_states" table
CREATE TABLE "auth"."oidc_runtime_states" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "kind" text NOT NULL,
  "state_key" text NOT NULL,
  "subject" text NULL,
  "family_id" text NULL,
  "payload" jsonb NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_oidc_runtime_states" PRIMARY KEY ("id"),
  CONSTRAINT "uq_oidc_runtime_states_kind_key" UNIQUE ("kind", "state_key"),
  CONSTRAINT "ck_oidc_runtime_states_kind" CHECK (kind = ANY (ARRAY['auth_request'::text, 'refresh_meta'::text, 'access_meta'::text, 'used_code'::text]))
);
-- Create index "idx_oidc_runtime_states_expires_at" to table: "oidc_runtime_states"
CREATE INDEX "idx_oidc_runtime_states_expires_at" ON "auth"."oidc_runtime_states" ("expires_at");
-- Create index "idx_oidc_runtime_states_family_id" to table: "oidc_runtime_states"
CREATE INDEX "idx_oidc_runtime_states_family_id" ON "auth"."oidc_runtime_states" ("family_id") WHERE (family_id IS NOT NULL);
-- Create index "idx_oidc_runtime_states_subject" to table: "oidc_runtime_states"
CREATE INDEX "idx_oidc_runtime_states_subject" ON "auth"."oidc_runtime_states" ("subject") WHERE (subject IS NOT NULL);
-- Create "signing_keys" table
CREATE TABLE "auth"."signing_keys" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "kid" text NOT NULL,
  "alg" text NOT NULL DEFAULT 'RS256',
  "status" text NOT NULL,
  "not_before" timestamptz NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "public_key" text NOT NULL,
  "private_key_enc" bytea NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_signing_keys" PRIMARY KEY ("id"),
  CONSTRAINT "uq_signing_keys_kid" UNIQUE ("kid"),
  CONSTRAINT "ck_signing_keys_alg" CHECK (alg = ANY (ARRAY['RS256'::text, 'ES256'::text, 'PS256'::text])),
  CONSTRAINT "ck_signing_keys_expires_after_not_before" CHECK (expires_at > not_before),
  CONSTRAINT "ck_signing_keys_status" CHECK (status = ANY (ARRAY['active'::text, 'retired'::text]))
);
-- Create index "uq_signing_keys_one_active" to table: "signing_keys"
CREATE UNIQUE INDEX "uq_signing_keys_one_active" ON "auth"."signing_keys" ("status") WHERE (status = 'active'::text);
-- Create "users" table
CREATE TABLE "auth"."users" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "sub" text NOT NULL,
  "email_normalized" text NULL,
  "email_verified" boolean NOT NULL DEFAULT false,
  "password_hash" text NULL,
  "totp_secret_enc" bytea NULL,
  "totp_enabled" boolean NOT NULL DEFAULT false,
  "totp_last_timestep" bigint NOT NULL DEFAULT 0,
  "totp_failed_attempts" integer NOT NULL DEFAULT 0,
  "totp_locked_until" timestamptz NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  "deleted_at" timestamptz NULL,
  CONSTRAINT "pk_users" PRIMARY KEY ("id"),
  CONSTRAINT "uq_users_sub" UNIQUE ("sub"),
  CONSTRAINT "ck_users_totp_failed_attempts_nonnegative" CHECK (totp_failed_attempts >= 0),
  CONSTRAINT "ck_users_totp_last_timestep_nonnegative" CHECK (totp_last_timestep >= 0)
);
-- Create index "uq_users_email_normalized_active" to table: "users"
CREATE UNIQUE INDEX "uq_users_email_normalized_active" ON "auth"."users" ("email_normalized") WHERE ((deleted_at IS NULL) AND (email_normalized IS NOT NULL));
-- Create "email_tokens" table
CREATE TABLE "auth"."email_tokens" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "token_hash" bytea NOT NULL,
  "kind" text NOT NULL,
  "user_id" bigint NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "used_at" timestamptz NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_email_tokens" PRIMARY KEY ("id"),
  CONSTRAINT "uq_email_tokens_token_hash" UNIQUE ("token_hash"),
  CONSTRAINT "fk_email_tokens_users" FOREIGN KEY ("user_id") REFERENCES "auth"."users" ("id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "ck_email_tokens_expires_after_created" CHECK (expires_at > created_at),
  CONSTRAINT "ck_email_tokens_kind" CHECK (kind = ANY (ARRAY['confirm_email'::text, 'password_reset'::text]))
);
-- Create index "idx_email_tokens_expires_at" to table: "email_tokens"
CREATE INDEX "idx_email_tokens_expires_at" ON "auth"."email_tokens" ("expires_at");
-- Create index "idx_email_tokens_user_id" to table: "email_tokens"
CREATE INDEX "idx_email_tokens_user_id" ON "auth"."email_tokens" ("user_id");
-- Create "federated_identities" table
CREATE TABLE "auth"."federated_identities" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "user_id" bigint NOT NULL,
  "provider" text NOT NULL,
  "subject" text NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_federated_identities" PRIMARY KEY ("id"),
  CONSTRAINT "uq_federated_identities_provider_subject" UNIQUE ("provider", "subject"),
  CONSTRAINT "fk_federated_identities_users" FOREIGN KEY ("user_id") REFERENCES "auth"."users" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "idx_federated_identities_user_id" to table: "federated_identities"
CREATE INDEX "idx_federated_identities_user_id" ON "auth"."federated_identities" ("user_id");
-- Create "clients" table
CREATE TABLE "auth"."clients" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "client_id" text NOT NULL,
  "redirect_uris" text[] NOT NULL DEFAULT '{}',
  "post_logout_redirect_uris" text[] NOT NULL DEFAULT '{}',
  "application_type" text NOT NULL DEFAULT 'web',
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_clients" PRIMARY KEY ("id"),
  CONSTRAINT "uq_clients_client_id" UNIQUE ("client_id"),
  CONSTRAINT "ck_clients_application_type" CHECK (application_type = ANY (ARRAY['web'::text, 'native'::text]))
);
-- Create "oauth_codes" table
CREATE TABLE "auth"."oauth_codes" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "code_hash" bytea NOT NULL,
  "client_id" text NOT NULL,
  "sub" text NOT NULL,
  "redirect_uri" text NOT NULL,
  "code_challenge" text NULL,
  "code_challenge_method" text NULL,
  "nonce" text NULL,
  "scope" text NOT NULL DEFAULT '',
  "auth_time" timestamptz NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "used_at" timestamptz NULL,
  "family_id" text NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_oauth_codes" PRIMARY KEY ("id"),
  CONSTRAINT "uq_oauth_codes_code_hash" UNIQUE ("code_hash"),
  CONSTRAINT "fk_oauth_codes_clients" FOREIGN KEY ("client_id") REFERENCES "auth"."clients" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "fk_oauth_codes_users" FOREIGN KEY ("sub") REFERENCES "auth"."users" ("sub") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "ck_oauth_codes_challenge_method" CHECK ((code_challenge_method IS NULL) OR (code_challenge_method = ANY (ARRAY['plain'::text, 'S256'::text]))),
  CONSTRAINT "ck_oauth_codes_ttl_60s" CHECK ((expires_at > auth_time) AND (expires_at <= (auth_time + '00:01:00'::interval)))
);
-- Create index "idx_oauth_codes_client_id" to table: "oauth_codes"
CREATE INDEX "idx_oauth_codes_client_id" ON "auth"."oauth_codes" ("client_id");
-- Create index "idx_oauth_codes_expires_at" to table: "oauth_codes"
CREATE INDEX "idx_oauth_codes_expires_at" ON "auth"."oauth_codes" ("expires_at");
-- Create index "idx_oauth_codes_sub" to table: "oauth_codes"
CREATE INDEX "idx_oauth_codes_sub" ON "auth"."oauth_codes" ("sub");
-- Create "oauth_ephemeral_states" table
CREATE UNLOGGED TABLE "auth"."oauth_ephemeral_states" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "state_hash" bytea NOT NULL,
  "client_id" text NOT NULL,
  "redirect_uri" text NOT NULL,
  "code_challenge" text NULL,
  "nonce" text NULL,
  "scope" text NOT NULL DEFAULT '',
  "expires_at" timestamptz NOT NULL,
  "used_at" timestamptz NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_oauth_ephemeral_states" PRIMARY KEY ("id"),
  CONSTRAINT "uq_oauth_ephemeral_states_state_hash" UNIQUE ("state_hash"),
  CONSTRAINT "fk_oauth_ephemeral_states_clients" FOREIGN KEY ("client_id") REFERENCES "auth"."clients" ("client_id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "ck_oauth_ephemeral_states_expires_after_created" CHECK (expires_at > created_at)
);
-- Create index "idx_oauth_ephemeral_states_client_id" to table: "oauth_ephemeral_states"
CREATE INDEX "idx_oauth_ephemeral_states_client_id" ON "auth"."oauth_ephemeral_states" ("client_id");
-- Create index "idx_oauth_ephemeral_states_expires_at" to table: "oauth_ephemeral_states"
CREATE INDEX "idx_oauth_ephemeral_states_expires_at" ON "auth"."oauth_ephemeral_states" ("expires_at");
-- Create "refresh_tokens" table
CREATE TABLE "auth"."refresh_tokens" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "family_id" text NOT NULL,
  "user_id" bigint NOT NULL,
  "token_hash" bytea NOT NULL,
  "expires_at" timestamptz NOT NULL,
  "revoked_at" timestamptz NULL,
  "replaced_by_id" bigint NULL,
  "grace_until" timestamptz NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_refresh_tokens" PRIMARY KEY ("id"),
  CONSTRAINT "uq_refresh_tokens_token_hash" UNIQUE ("token_hash"),
  CONSTRAINT "fk_refresh_tokens_replaced_by" FOREIGN KEY ("replaced_by_id") REFERENCES "auth"."refresh_tokens" ("id") ON UPDATE NO ACTION ON DELETE SET NULL,
  CONSTRAINT "fk_refresh_tokens_users" FOREIGN KEY ("user_id") REFERENCES "auth"."users" ("id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "ck_refresh_tokens_expires_after_created" CHECK (expires_at > created_at),
  CONSTRAINT "ck_refresh_tokens_grace_until_lte_expires_at" CHECK ((grace_until IS NULL) OR (grace_until <= expires_at))
);
-- Create index "idx_refresh_tokens_expires_at" to table: "refresh_tokens"
CREATE INDEX "idx_refresh_tokens_expires_at" ON "auth"."refresh_tokens" ("expires_at");
-- Create index "idx_refresh_tokens_family_id" to table: "refresh_tokens"
CREATE INDEX "idx_refresh_tokens_family_id" ON "auth"."refresh_tokens" ("family_id");
-- Create index "idx_refresh_tokens_replaced_by_id" to table: "refresh_tokens"
CREATE INDEX "idx_refresh_tokens_replaced_by_id" ON "auth"."refresh_tokens" ("replaced_by_id");
-- Create index "idx_refresh_tokens_user_id" to table: "refresh_tokens"
CREATE INDEX "idx_refresh_tokens_user_id" ON "auth"."refresh_tokens" ("user_id");
-- Create "sessions" table
CREATE TABLE "auth"."sessions" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "id_hash" bytea NOT NULL,
  "sub" text NOT NULL,
  "auth_time" timestamptz NOT NULL,
  "last_seen_at" timestamptz NOT NULL DEFAULT now(),
  "expires_at" timestamptz NOT NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_sessions" PRIMARY KEY ("id"),
  CONSTRAINT "uq_sessions_id_hash" UNIQUE ("id_hash"),
  CONSTRAINT "fk_sessions_users" FOREIGN KEY ("sub") REFERENCES "auth"."users" ("sub") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "ck_sessions_expires_after_auth" CHECK (expires_at > auth_time)
);
-- Create index "idx_sessions_expires_at" to table: "sessions"
CREATE INDEX "idx_sessions_expires_at" ON "auth"."sessions" ("expires_at");
-- Create index "idx_sessions_sub" to table: "sessions"
CREATE INDEX "idx_sessions_sub" ON "auth"."sessions" ("sub");
-- Create "totp_backup_codes" table
CREATE TABLE "auth"."totp_backup_codes" (
  "id" bigint NOT NULL GENERATED ALWAYS AS IDENTITY,
  "user_id" bigint NOT NULL,
  "code_hash" bytea NOT NULL,
  "used_at" timestamptz NULL,
  "created_at" timestamptz NOT NULL DEFAULT now(),
  "updated_at" timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT "pk_totp_backup_codes" PRIMARY KEY ("id"),
  CONSTRAINT "uq_totp_backup_codes_code_hash" UNIQUE ("code_hash"),
  CONSTRAINT "fk_totp_backup_codes_users" FOREIGN KEY ("user_id") REFERENCES "auth"."users" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "idx_totp_backup_codes_user_id" to table: "totp_backup_codes"
CREATE INDEX "idx_totp_backup_codes_user_id" ON "auth"."totp_backup_codes" ("user_id");
