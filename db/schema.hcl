table "clients" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "client_id" {
    null = false
    type = text
  }
  column "redirect_uris" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "post_logout_redirect_uris" {
    null    = false
    type    = sql("text[]")
    default = "{}"
  }
  column "application_type" {
    null    = false
    type    = text
    default = "web"
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_clients" {
    columns = [column.id]
  }
  check "ck_clients_application_type" {
    expr = "(application_type = ANY (ARRAY['web'::text, 'native'::text]))"
  }
  unique "uq_clients_client_id" {
    columns = [column.client_id]
  }
}
table "email_tokens" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "token_hash" {
    null = false
    type = bytea
  }
  column "kind" {
    null = false
    type = text
  }
  column "user_id" {
    null = false
    type = bigint
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "used_at" {
    null = true
    type = timestamptz
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_email_tokens" {
    columns = [column.id]
  }
  foreign_key "fk_email_tokens_users" {
    columns     = [column.user_id]
    ref_columns = [table.users.column.id]
    on_update   = NO_ACTION
    on_delete   = CASCADE
  }
  index "idx_email_tokens_expires_at" {
    columns = [column.expires_at]
  }
  index "idx_email_tokens_user_id" {
    columns = [column.user_id]
  }
  check "ck_email_tokens_expires_after_created" {
    expr = "(expires_at > created_at)"
  }
  check "ck_email_tokens_kind" {
    expr = "(kind = ANY (ARRAY['confirm_email'::text, 'password_reset'::text]))"
  }
  unique "uq_email_tokens_token_hash" {
    columns = [column.token_hash]
  }
}
table "federated_identities" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "user_id" {
    null = false
    type = bigint
  }
  column "provider" {
    null = false
    type = text
  }
  column "subject" {
    null = false
    type = text
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_federated_identities" {
    columns = [column.id]
  }
  foreign_key "fk_federated_identities_users" {
    columns     = [column.user_id]
    ref_columns = [table.users.column.id]
    on_update   = NO_ACTION
    on_delete   = CASCADE
  }
  index "idx_federated_identities_user_id" {
    columns = [column.user_id]
  }
  unique "uq_federated_identities_provider_subject" {
    columns = [column.provider, column.subject]
  }
}
table "oauth_codes" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "code_hash" {
    null = false
    type = bytea
  }
  column "client_id" {
    null = false
    type = text
  }
  column "sub" {
    null = false
    type = text
  }
  column "redirect_uri" {
    null = false
    type = text
  }
  column "code_challenge" {
    null = true
    type = text
  }
  column "code_challenge_method" {
    null = true
    type = text
  }
  column "nonce" {
    null = true
    type = text
  }
  column "scope" {
    null    = false
    type    = text
    default = ""
  }
  column "auth_time" {
    null = false
    type = timestamptz
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "used_at" {
    null = true
    type = timestamptz
  }
  column "family_id" {
    null = false
    type = text
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_oauth_codes" {
    columns = [column.id]
  }
  foreign_key "fk_oauth_codes_clients" {
    columns     = [column.client_id]
    ref_columns = [table.clients.column.client_id]
    on_update   = NO_ACTION
    on_delete   = CASCADE
  }
  foreign_key "fk_oauth_codes_users" {
    columns     = [column.sub]
    ref_columns = [table.users.column.sub]
    on_update   = NO_ACTION
    on_delete   = CASCADE
  }
  index "idx_oauth_codes_client_id" {
    columns = [column.client_id]
  }
  index "idx_oauth_codes_expires_at" {
    columns = [column.expires_at]
  }
  index "idx_oauth_codes_sub" {
    columns = [column.sub]
  }
  check "ck_oauth_codes_challenge_method" {
    expr = "((code_challenge_method IS NULL) OR (code_challenge_method = ANY (ARRAY['plain'::text, 'S256'::text])))"
  }
  check "ck_oauth_codes_ttl_60s" {
    expr = "((expires_at > auth_time) AND (expires_at <= (auth_time + '00:01:00'::interval)))"
  }
  unique "uq_oauth_codes_code_hash" {
    columns = [column.code_hash]
  }
}
table "oauth_ephemeral_states" {
  schema   = schema.auth
  unlogged = true
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "state_hash" {
    null = false
    type = bytea
  }
  column "client_id" {
    null = false
    type = text
  }
  column "redirect_uri" {
    null = false
    type = text
  }
  column "code_challenge" {
    null = true
    type = text
  }
  column "nonce" {
    null = true
    type = text
  }
  column "scope" {
    null    = false
    type    = text
    default = ""
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "used_at" {
    null = true
    type = timestamptz
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_oauth_ephemeral_states" {
    columns = [column.id]
  }
  foreign_key "fk_oauth_ephemeral_states_clients" {
    columns     = [column.client_id]
    ref_columns = [table.clients.column.client_id]
    on_update   = NO_ACTION
    on_delete   = CASCADE
  }
  index "idx_oauth_ephemeral_states_client_id" {
    columns = [column.client_id]
  }
  index "idx_oauth_ephemeral_states_expires_at" {
    columns = [column.expires_at]
  }
  check "ck_oauth_ephemeral_states_expires_after_created" {
    expr = "(expires_at > created_at)"
  }
  unique "uq_oauth_ephemeral_states_state_hash" {
    columns = [column.state_hash]
  }
}
table "oidc_runtime_states" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "kind" {
    null = false
    type = text
  }
  column "state_key" {
    null = false
    type = text
  }
  column "subject" {
    null = true
    type = text
  }
  column "family_id" {
    null = true
    type = text
  }
  column "payload" {
    null = false
    type = jsonb
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_oidc_runtime_states" {
    columns = [column.id]
  }
  index "idx_oidc_runtime_states_expires_at" {
    columns = [column.expires_at]
  }
  index "idx_oidc_runtime_states_family_id" {
    columns = [column.family_id]
    where   = "(family_id IS NOT NULL)"
  }
  index "idx_oidc_runtime_states_subject" {
    columns = [column.subject]
    where   = "(subject IS NOT NULL)"
  }
  check "ck_oidc_runtime_states_kind" {
    expr = "(kind = ANY (ARRAY['auth_request'::text, 'refresh_meta'::text, 'access_meta'::text, 'used_code'::text]))"
  }
  unique "uq_oidc_runtime_states_kind_key" {
    columns = [column.kind, column.state_key]
  }
}
table "refresh_tokens" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "family_id" {
    null = false
    type = text
  }
  column "user_id" {
    null = false
    type = bigint
  }
  column "token_hash" {
    null = false
    type = bytea
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "revoked_at" {
    null = true
    type = timestamptz
  }
  column "replaced_by_id" {
    null = true
    type = bigint
  }
  column "grace_until" {
    null = true
    type = timestamptz
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_refresh_tokens" {
    columns = [column.id]
  }
  foreign_key "fk_refresh_tokens_replaced_by" {
    columns     = [column.replaced_by_id]
    ref_columns = [table.refresh_tokens.column.id]
    on_update   = NO_ACTION
    on_delete   = SET_NULL
  }
  foreign_key "fk_refresh_tokens_users" {
    columns     = [column.user_id]
    ref_columns = [table.users.column.id]
    on_update   = NO_ACTION
    on_delete   = CASCADE
  }
  index "idx_refresh_tokens_expires_at" {
    columns = [column.expires_at]
  }
  index "idx_refresh_tokens_family_id" {
    columns = [column.family_id]
  }
  index "idx_refresh_tokens_replaced_by_id" {
    columns = [column.replaced_by_id]
  }
  index "idx_refresh_tokens_user_id" {
    columns = [column.user_id]
  }
  check "ck_refresh_tokens_expires_after_created" {
    expr = "(expires_at > created_at)"
  }
  check "ck_refresh_tokens_grace_until_lte_expires_at" {
    expr = "((grace_until IS NULL) OR (grace_until <= expires_at))"
  }
  unique "uq_refresh_tokens_token_hash" {
    columns = [column.token_hash]
  }
}
table "sessions" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "id_hash" {
    null = false
    type = bytea
  }
  column "sub" {
    null = false
    type = text
  }
  column "auth_time" {
    null = false
    type = timestamptz
  }
  column "last_seen_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_sessions" {
    columns = [column.id]
  }
  foreign_key "fk_sessions_users" {
    columns     = [column.sub]
    ref_columns = [table.users.column.sub]
    on_update   = NO_ACTION
    on_delete   = CASCADE
  }
  index "idx_sessions_expires_at" {
    columns = [column.expires_at]
  }
  index "idx_sessions_sub" {
    columns = [column.sub]
  }
  check "ck_sessions_expires_after_auth" {
    expr = "(expires_at > auth_time)"
  }
  unique "uq_sessions_id_hash" {
    columns = [column.id_hash]
  }
}
table "signing_keys" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "kid" {
    null = false
    type = text
  }
  column "alg" {
    null    = false
    type    = text
    default = "RS256"
  }
  column "status" {
    null = false
    type = text
  }
  column "not_before" {
    null = false
    type = timestamptz
  }
  column "expires_at" {
    null = false
    type = timestamptz
  }
  column "public_key" {
    null = false
    type = text
  }
  column "private_key_enc" {
    null = false
    type = bytea
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_signing_keys" {
    columns = [column.id]
  }
  index "uq_signing_keys_one_active" {
    unique  = true
    columns = [column.status]
    where   = "(status = 'active'::text)"
  }
  check "ck_signing_keys_alg" {
    expr = "(alg = ANY (ARRAY['RS256'::text, 'ES256'::text, 'PS256'::text]))"
  }
  check "ck_signing_keys_expires_after_not_before" {
    expr = "(expires_at > not_before)"
  }
  check "ck_signing_keys_status" {
    expr = "(status = ANY (ARRAY['active'::text, 'retired'::text]))"
  }
  unique "uq_signing_keys_kid" {
    columns = [column.kid]
  }
}
table "totp_backup_codes" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "user_id" {
    null = false
    type = bigint
  }
  column "code_hash" {
    null = false
    type = bytea
  }
  column "used_at" {
    null = true
    type = timestamptz
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  primary_key "pk_totp_backup_codes" {
    columns = [column.id]
  }
  foreign_key "fk_totp_backup_codes_users" {
    columns     = [column.user_id]
    ref_columns = [table.users.column.id]
    on_update   = NO_ACTION
    on_delete   = CASCADE
  }
  index "idx_totp_backup_codes_user_id" {
    columns = [column.user_id]
  }
  unique "uq_totp_backup_codes_code_hash" {
    columns = [column.code_hash]
  }
}
table "users" {
  schema = schema.auth
  column "id" {
    null = false
    type = bigint
    identity {
      generated = ALWAYS
    }
  }
  column "sub" {
    null = false
    type = text
  }
  column "email_normalized" {
    null = true
    type = text
  }
  column "email_verified" {
    null    = false
    type    = boolean
    default = false
  }
  column "password_hash" {
    null = true
    type = text
  }
  column "totp_secret_enc" {
    null = true
    type = bytea
  }
  column "totp_enabled" {
    null    = false
    type    = boolean
    default = false
  }
  column "totp_last_timestep" {
    null    = false
    type    = bigint
    default = 0
  }
  column "totp_failed_attempts" {
    null    = false
    type    = integer
    default = 0
  }
  column "totp_locked_until" {
    null = true
    type = timestamptz
  }
  column "created_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "updated_at" {
    null    = false
    type    = timestamptz
    default = sql("now()")
  }
  column "deleted_at" {
    null = true
    type = timestamptz
  }
  primary_key "pk_users" {
    columns = [column.id]
  }
  index "uq_users_email_normalized_active" {
    unique  = true
    columns = [column.email_normalized]
    where   = "((deleted_at IS NULL) AND (email_normalized IS NOT NULL))"
  }
  check "ck_users_totp_failed_attempts_nonnegative" {
    expr = "(totp_failed_attempts >= 0)"
  }
  check "ck_users_totp_last_timestep_nonnegative" {
    expr = "(totp_last_timestep >= 0)"
  }
  unique "uq_users_sub" {
    columns = [column.sub]
  }
}
schema "auth" {
}
