--liquibase formatted sql

--changeset Krzysztof Bogdan:org-001-initial-schema logicalFilePath:changelog-org.xml
--md5 9:882622e91b2d16583193b6557d50de48
--description createTable tableName=organization; createTable tableName=users; sql; sql; createTable tableName=user_tokens; createIndex indexName=ix_user_tokens_user_context, tableName=user_tokens; createTable tableName=mail_log; createIndex indexName=ix_mail_l...
CREATE TABLE organization (id INTEGER NOT NULL, name TEXT NOT NULL, slug TEXT NOT NULL, "plan" TEXT NOT NULL, inserted_at TEXT NOT NULL, updated_at TEXT NOT NULL, CONSTRAINT PK_ORGANIZATION PRIMARY KEY (id));
CREATE TABLE users (id INTEGER CONSTRAINT PK_USERS PRIMARY KEY AUTOINCREMENT NOT NULL, login TEXT NOT NULL, external_id TEXT NOT NULL, email_canonical TEXT, email_original TEXT, hashed_password TEXT, email_verified_at TEXT, invited_at TEXT, suspended_at TEXT, deleted_at TEXT, timezone TEXT DEFAULT 'UTC' NOT NULL, locale TEXT DEFAULT 'en' NOT NULL, inserted_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE (external_id));
CREATE UNIQUE INDEX users_login_unique
            ON users(login) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX users_email_canonical_verified_unique
            ON users(email_canonical) WHERE email_verified_at IS NOT NULL AND deleted_at IS NULL;
CREATE TABLE user_tokens (id INTEGER CONSTRAINT PK_USER_TOKENS PRIMARY KEY AUTOINCREMENT NOT NULL, user_id INTEGER NOT NULL, token BLOB NOT NULL, context TEXT NOT NULL, sent_to TEXT, inserted_at TEXT NOT NULL, CONSTRAINT fk_user_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, UNIQUE (token));
CREATE INDEX ix_user_tokens_user_context ON user_tokens(user_id, context);
CREATE TABLE mail_log (id INTEGER CONSTRAINT PK_MAIL_LOG PRIMARY KEY AUTOINCREMENT NOT NULL, mail_type TEXT NOT NULL, from_address TEXT NOT NULL, to_address TEXT NOT NULL, subject TEXT NOT NULL, sent_at TEXT NOT NULL, body TEXT NOT NULL, result TEXT, suppressed_reason TEXT);
CREATE INDEX ix_mail_log_sent_at ON mail_log(sent_at);
CREATE TABLE mail_throttle_override (id INTEGER CONSTRAINT PK_MAIL_THROTTLE_OVERRIDE PRIMARY KEY AUTOINCREMENT NOT NULL, to_address TEXT NOT NULL, inserted_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE INDEX ix_mail_throttle_override_to_expires ON mail_throttle_override(to_address, expires_at);
CREATE TABLE user_profiles (id INTEGER CONSTRAINT PK_USER_PROFILES PRIMARY KEY AUTOINCREMENT NOT NULL, user_id INTEGER NOT NULL, display_name TEXT, first_name TEXT, last_name TEXT, inserted_at TEXT NOT NULL, updated_at TEXT NOT NULL, CONSTRAINT fk_user_profiles_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, UNIQUE (user_id));
CREATE TABLE user_attributes (id INTEGER CONSTRAINT PK_USER_ATTRIBUTES PRIMARY KEY AUTOINCREMENT NOT NULL, user_id INTEGER NOT NULL, "key" TEXT NOT NULL, value TEXT, inserted_at TEXT NOT NULL, CONSTRAINT fk_user_attributes_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE INDEX ix_user_attributes_user_key ON user_attributes(user_id, "key");
CREATE TABLE attribute_definitions (id INTEGER CONSTRAINT PK_ATTRIBUTE_DEFINITIONS PRIMARY KEY AUTOINCREMENT NOT NULL, name TEXT NOT NULL, description TEXT, inserted_at TEXT NOT NULL, UNIQUE (name));
CREATE TABLE groups (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                name          TEXT    NOT NULL UNIQUE,
                description   TEXT,
                builtin_kind  TEXT,
                "system"      INTEGER NOT NULL DEFAULT 0,
                default_group INTEGER NOT NULL DEFAULT 0,
                inserted_at   TEXT    NOT NULL,
                updated_at    TEXT    NOT NULL,
                CHECK ((builtin_kind IS NULL) = ("system" = 0))
            );
CREATE UNIQUE INDEX uq_groups_builtin_kind
            ON groups(builtin_kind) WHERE builtin_kind IS NOT NULL;
CREATE TABLE group_memberships (id INTEGER CONSTRAINT PK_GROUP_MEMBERSHIPS PRIMARY KEY AUTOINCREMENT NOT NULL, group_id INTEGER NOT NULL, user_id INTEGER NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_group_memberships_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, CONSTRAINT fk_group_memberships_group FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_group_memberships_group_user ON group_memberships(group_id, user_id);
CREATE TABLE session_activity (id INTEGER CONSTRAINT PK_SESSION_ACTIVITY PRIMARY KEY AUTOINCREMENT NOT NULL, session_token_id INTEGER NOT NULL, ip_address TEXT NOT NULL, user_agent TEXT NOT NULL, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL, CONSTRAINT fk_session_activity_token FOREIGN KEY (session_token_id) REFERENCES user_tokens(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_session_activity_token_ip_ua ON session_activity(session_token_id, ip_address, user_agent);
CREATE TABLE symmetric_cryptographic_key (id INTEGER CONSTRAINT PK_SYMMETRIC_CRYPTOGRAPHIC_KEY PRIMARY KEY AUTOINCREMENT NOT NULL, kid TEXT NOT NULL, name TEXT NOT NULL, kek_id INTEGER, material_ciphertext BLOB NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_symmetric_key_kek FOREIGN KEY (kek_id) REFERENCES symmetric_cryptographic_key(id), UNIQUE (kid));
CREATE UNIQUE INDEX uq_symmetric_key_name_inserted ON symmetric_cryptographic_key(name, inserted_at);
CREATE TABLE applications (id INTEGER CONSTRAINT PK_APPLICATIONS PRIMARY KEY AUTOINCREMENT NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL, slug TEXT NOT NULL, description TEXT, status TEXT DEFAULT 'ACTIVE' NOT NULL, launcher_url TEXT, inserted_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE (slug));
CREATE TABLE saml_configs (id INTEGER CONSTRAINT PK_SAML_CONFIGS PRIMARY KEY AUTOINCREMENT NOT NULL, application_id INTEGER NOT NULL, entity_id TEXT NOT NULL, require_signed_authn_request INTEGER DEFAULT 1 NOT NULL, allow_idp_initiated INTEGER DEFAULT 0 NOT NULL, default_relay_state TEXT, nameid_source TEXT NOT NULL, nameid_format TEXT NOT NULL, sign_scope TEXT DEFAULT 'ASSERTION' NOT NULL, encryption_enabled INTEGER DEFAULT 0 NOT NULL, encryption_scope TEXT, encryption_key_transport TEXT, encryption_data_algorithm TEXT, slo_enabled INTEGER DEFAULT 0 NOT NULL, slo_sp_url TEXT, slo_sp_binding TEXT, slo_sign_logout_request INTEGER DEFAULT 1 NOT NULL, slo_sign_logout_response INTEGER DEFAULT 1 NOT NULL, slo_require_signed_logout_request INTEGER DEFAULT 1 NOT NULL, slo_require_signed_logout_response INTEGER DEFAULT 1 NOT NULL, metadata_source_type TEXT, metadata_source_url TEXT, metadata_auto_refresh INTEGER DEFAULT 0 NOT NULL, metadata_last_refreshed_at TEXT, metadata_last_refresh_status TEXT, inserted_at TEXT NOT NULL, updated_at TEXT NOT NULL, CONSTRAINT fk_saml_configs_application FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE, UNIQUE (application_id), UNIQUE (entity_id));
CREATE TABLE saml_acs_endpoints (id INTEGER CONSTRAINT PK_SAML_ACS_ENDPOINTS PRIMARY KEY AUTOINCREMENT NOT NULL, saml_config_id INTEGER NOT NULL, acs_index INTEGER NOT NULL, binding TEXT NOT NULL, location TEXT NOT NULL, source TEXT DEFAULT 'MANUAL' NOT NULL, is_default INTEGER DEFAULT 0 NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_saml_acs_config FOREIGN KEY (saml_config_id) REFERENCES saml_configs(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_saml_acs_config_index ON saml_acs_endpoints(saml_config_id, acs_index);
CREATE UNIQUE INDEX uq_saml_acs_default
            ON saml_acs_endpoints(saml_config_id) WHERE is_default = 1;
CREATE TABLE saml_sp_certificates (id INTEGER CONSTRAINT PK_SAML_SP_CERTIFICATES PRIMARY KEY AUTOINCREMENT NOT NULL, saml_config_id INTEGER NOT NULL, cert_use TEXT NOT NULL, pem TEXT NOT NULL, fingerprint TEXT NOT NULL, algorithm TEXT, valid_from TEXT, valid_to TEXT, source TEXT NOT NULL, note TEXT, added_by TEXT, dropped_from_metadata_at TEXT, inserted_at TEXT NOT NULL, CONSTRAINT fk_saml_sp_cert_config FOREIGN KEY (saml_config_id) REFERENCES saml_configs(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_saml_sp_cert_fingerprint ON saml_sp_certificates(saml_config_id, fingerprint);
CREATE TABLE saml_signing_keys (id INTEGER CONSTRAINT PK_SAML_SIGNING_KEYS PRIMARY KEY AUTOINCREMENT NOT NULL, saml_config_id INTEGER NOT NULL, status TEXT NOT NULL, pem_certificate TEXT NOT NULL, dek_id INTEGER NOT NULL, material_ciphertext BLOB NOT NULL, signature_algorithm TEXT NOT NULL, digest_algorithm TEXT NOT NULL, fingerprint TEXT NOT NULL, valid_from TEXT NOT NULL, valid_to TEXT NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_saml_signing_key_dek FOREIGN KEY (dek_id) REFERENCES symmetric_cryptographic_key(id), CONSTRAINT fk_saml_signing_key_config FOREIGN KEY (saml_config_id) REFERENCES saml_configs(id) ON DELETE CASCADE);
CREATE INDEX ix_saml_signing_keys_config ON saml_signing_keys(saml_config_id);
CREATE UNIQUE INDEX uq_saml_signing_key_active
            ON saml_signing_keys(saml_config_id) WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX uq_saml_signing_key_next
            ON saml_signing_keys(saml_config_id) WHERE status = 'NEXT';
CREATE TABLE saml_attribute_mappings (id INTEGER CONSTRAINT PK_SAML_ATTRIBUTE_MAPPINGS PRIMARY KEY AUTOINCREMENT NOT NULL, saml_config_id INTEGER NOT NULL, source_attribute TEXT NOT NULL, saml_attribute_name TEXT NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_saml_attr_map_config FOREIGN KEY (saml_config_id) REFERENCES saml_configs(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_saml_attr_map_name ON saml_attribute_mappings(saml_config_id, saml_attribute_name);
CREATE TABLE application_group_access (id INTEGER CONSTRAINT PK_APPLICATION_GROUP_ACCESS PRIMARY KEY AUTOINCREMENT NOT NULL, application_id INTEGER NOT NULL, group_id INTEGER NOT NULL, role TEXT, inserted_at TEXT NOT NULL, CONSTRAINT fk_app_group_access_group FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE, CONSTRAINT fk_app_group_access_app FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_app_group_access ON application_group_access(application_id, group_id);
CREATE INDEX ix_app_group_access_group ON application_group_access(group_id);
CREATE TABLE application_auth_events (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                user_id        INTEGER REFERENCES users(id) ON DELETE SET NULL,
                subject        TEXT,
                event_type     TEXT    NOT NULL,
                result         TEXT    NOT NULL,
                source_ip      TEXT,
                detail         TEXT,
                occurred_at    TEXT    NOT NULL
            );
CREATE INDEX ix_app_auth_events_app_time ON application_auth_events(application_id, occurred_at);
CREATE TABLE oidc_signing_keys (id INTEGER CONSTRAINT PK_OIDC_SIGNING_KEYS PRIMARY KEY AUTOINCREMENT NOT NULL, kid TEXT NOT NULL, status TEXT NOT NULL, public_key_der BLOB NOT NULL, dek_id INTEGER NOT NULL, material_ciphertext BLOB NOT NULL, signature_algorithm TEXT NOT NULL, valid_from TEXT NOT NULL, valid_to TEXT NOT NULL, inserted_at TEXT NOT NULL, retired_at TEXT, CONSTRAINT fk_oidc_signing_key_dek FOREIGN KEY (dek_id) REFERENCES symmetric_cryptographic_key(id), UNIQUE (kid));
CREATE UNIQUE INDEX uq_oidc_signing_key_active
            ON oidc_signing_keys(status) WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX uq_oidc_signing_key_next
            ON oidc_signing_keys(status) WHERE status = 'NEXT';
CREATE TABLE oidc_clients (id INTEGER CONSTRAINT PK_OIDC_CLIENTS PRIMARY KEY AUTOINCREMENT NOT NULL, application_id INTEGER NOT NULL, client_id TEXT NOT NULL, client_type TEXT NOT NULL, secret_hash BLOB, scopes TEXT NOT NULL, require_consent INTEGER DEFAULT 0 NOT NULL, require_pkce INTEGER DEFAULT 1 NOT NULL, allow_refresh_tokens INTEGER DEFAULT 0 NOT NULL, logout_enabled INTEGER DEFAULT 1 NOT NULL, backchannel_logout_uri TEXT, frontchannel_logout_uri TEXT, inserted_at TEXT NOT NULL, updated_at TEXT NOT NULL, CONSTRAINT fk_oidc_client_application FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE, UNIQUE (application_id), UNIQUE (client_id));
CREATE TABLE oidc_redirect_uris (id INTEGER CONSTRAINT PK_OIDC_REDIRECT_URIS PRIMARY KEY AUTOINCREMENT NOT NULL, oidc_client_id INTEGER NOT NULL, uri TEXT NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_oidc_redirect_client FOREIGN KEY (oidc_client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_oidc_redirect_client_uri ON oidc_redirect_uris(oidc_client_id, uri);
CREATE TABLE oidc_authorization_codes (id INTEGER CONSTRAINT PK_OIDC_AUTHORIZATION_CODES PRIMARY KEY AUTOINCREMENT NOT NULL, code_hash BLOB NOT NULL, oidc_client_id INTEGER NOT NULL, user_id INTEGER NOT NULL, session_token_id INTEGER NOT NULL, redirect_uri TEXT NOT NULL, scopes TEXT NOT NULL, nonce TEXT, code_challenge TEXT, code_challenge_method TEXT, auth_time TEXT NOT NULL, issued_at TEXT NOT NULL, CONSTRAINT fk_oidc_code_session FOREIGN KEY (session_token_id) REFERENCES user_tokens(id) ON DELETE CASCADE, CONSTRAINT fk_oidc_code_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, CONSTRAINT fk_oidc_code_client FOREIGN KEY (oidc_client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE, UNIQUE (code_hash));
CREATE INDEX ix_oidc_codes_issued_at ON oidc_authorization_codes(issued_at);
CREATE TABLE oidc_refresh_tokens (id INTEGER CONSTRAINT PK_OIDC_REFRESH_TOKENS PRIMARY KEY AUTOINCREMENT NOT NULL, token_hash BLOB NOT NULL, family_id TEXT NOT NULL, oidc_client_id INTEGER NOT NULL, user_id INTEGER NOT NULL, session_token_id INTEGER NOT NULL, scopes TEXT NOT NULL, nonce TEXT, auth_time TEXT NOT NULL, issued_at TEXT NOT NULL, used_at TEXT, CONSTRAINT fk_oidc_refresh_session FOREIGN KEY (session_token_id) REFERENCES user_tokens(id) ON DELETE CASCADE, CONSTRAINT fk_oidc_refresh_client FOREIGN KEY (oidc_client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE, CONSTRAINT fk_oidc_refresh_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, UNIQUE (token_hash));
CREATE INDEX ix_oidc_refresh_family ON oidc_refresh_tokens(family_id);
CREATE INDEX ix_oidc_refresh_issued_at ON oidc_refresh_tokens(issued_at);
CREATE TABLE oidc_consents (id INTEGER CONSTRAINT PK_OIDC_CONSENTS PRIMARY KEY AUTOINCREMENT NOT NULL, oidc_client_id INTEGER NOT NULL, user_id INTEGER NOT NULL, scopes TEXT NOT NULL, granted_at TEXT NOT NULL, CONSTRAINT fk_oidc_consent_client FOREIGN KEY (oidc_client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE, CONSTRAINT fk_oidc_consent_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_oidc_consent_client_user ON oidc_consents(oidc_client_id, user_id);
CREATE TABLE oidc_sessions (id INTEGER CONSTRAINT PK_OIDC_SESSIONS PRIMARY KEY AUTOINCREMENT NOT NULL, oidc_client_id INTEGER NOT NULL, user_id INTEGER NOT NULL, session_token_id INTEGER NOT NULL, sid TEXT NOT NULL, created_at TEXT NOT NULL, terminated_at TEXT, CONSTRAINT fk_oidc_session_client FOREIGN KEY (oidc_client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE, CONSTRAINT fk_oidc_session_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE INDEX ix_oidc_sessions_session_token ON oidc_sessions(session_token_id);
CREATE INDEX ix_oidc_sessions_user ON oidc_sessions(user_id, terminated_at);
CREATE UNIQUE INDEX uq_oidc_session_open
            ON oidc_sessions(oidc_client_id, session_token_id) WHERE terminated_at IS NULL;
CREATE TABLE oidc_post_logout_redirect_uris (id INTEGER CONSTRAINT PK_OIDC_POST_LOGOUT_REDIRECT_URIS PRIMARY KEY AUTOINCREMENT NOT NULL, oidc_client_id INTEGER NOT NULL, uri TEXT NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_oidc_post_logout_client FOREIGN KEY (oidc_client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_oidc_post_logout_client_uri ON oidc_post_logout_redirect_uris(oidc_client_id, uri);
CREATE TABLE consumed_saml_request_ids (id INTEGER CONSTRAINT PK_CONSUMED_SAML_REQUEST_IDS PRIMARY KEY AUTOINCREMENT NOT NULL, dedupe_key TEXT NOT NULL, consumed_at TEXT NOT NULL, UNIQUE (dedupe_key));
CREATE INDEX ix_consumed_saml_request_ids_at ON consumed_saml_request_ids(consumed_at);
CREATE TABLE federated_sp_sessions (id INTEGER CONSTRAINT PK_FEDERATED_SP_SESSIONS PRIMARY KEY AUTOINCREMENT NOT NULL, user_id INTEGER NOT NULL, application_id INTEGER NOT NULL, name_id TEXT NOT NULL, name_id_format TEXT NOT NULL, session_index TEXT, created_at TEXT NOT NULL, terminated_at TEXT, CONSTRAINT fk_federated_sessions_app FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE, CONSTRAINT fk_federated_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE INDEX ix_federated_sp_sessions_user ON federated_sp_sessions(user_id, terminated_at);
CREATE INDEX ix_federated_sp_sessions_session_index ON federated_sp_sessions(session_index);
CREATE TABLE slo_cascades (id INTEGER CONSTRAINT PK_SLO_CASCADES PRIMARY KEY AUTOINCREMENT NOT NULL, token_hash TEXT NOT NULL, user_id INTEGER NOT NULL, current_application_id INTEGER, current_request_id TEXT, final_redirect TEXT, only_application_id INTEGER, attempted_application_ids TEXT, created_at TEXT NOT NULL, CONSTRAINT fk_slo_cascades_only_app FOREIGN KEY (only_application_id) REFERENCES applications(id) ON DELETE CASCADE, CONSTRAINT fk_slo_cascades_app FOREIGN KEY (current_application_id) REFERENCES applications(id) ON DELETE CASCADE, CONSTRAINT fk_slo_cascades_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, UNIQUE (token_hash));
CREATE INDEX ix_slo_cascades_created ON slo_cascades(created_at);
CREATE TABLE oidc_claim_mappings (id INTEGER CONSTRAINT PK_OIDC_CLAIM_MAPPINGS PRIMARY KEY AUTOINCREMENT NOT NULL, oidc_client_id INTEGER NOT NULL, source_attribute TEXT NOT NULL, claim_name TEXT NOT NULL, scope TEXT NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_oidc_claim_map_client FOREIGN KEY (oidc_client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_oidc_claim_map_name ON oidc_claim_mappings(oidc_client_id, claim_name);

--changeset Krzysztof Bogdan:org-002-custom-domains logicalFilePath:changelog-org.xml
--md5 9:0072dd7a9a50ffbe190d3f358f4be8ba
--description createTable tableName=custom_domains
CREATE TABLE custom_domains (host TEXT NOT NULL, created_at TEXT NOT NULL, CONSTRAINT PK_CUSTOM_DOMAINS PRIMARY KEY (host));

--changeset Mariusz Szymański:org-002-scim logicalFilePath:changelog-org.xml
--md5 9:88834e8d30e1aa09a0d3976beb297a04
--description createTable tableName=scim_connections; createTable tableName=scim_mappings; createIndex indexName=uq_scim_mappings_path, tableName=scim_mappings; createTable tableName=scim_scope_groups; createIndex indexName=uq_scim_scope_groups, tableName=scim_...
CREATE TABLE scim_connections (id INTEGER CONSTRAINT PK_SCIM_CONNECTIONS PRIMARY KEY AUTOINCREMENT NOT NULL, application_id INTEGER NOT NULL, enabled INTEGER DEFAULT 0 NOT NULL, base_url TEXT, token_dek_id INTEGER, token_ciphertext BLOB, users_endpoint TEXT, groups_endpoint TEXT, patch_supported INTEGER DEFAULT 0 NOT NULL, filter_supported INTEGER DEFAULT 1 NOT NULL, pagination_mode TEXT, schemas_json TEXT, verified_at TEXT, last_test_status TEXT, last_test_detail TEXT, last_test_transcript TEXT, paused_since TEXT, pause_reason TEXT, username_source TEXT DEFAULT 'EMAIL' NOT NULL, op_create INTEGER DEFAULT 1 NOT NULL, op_update INTEGER DEFAULT 1 NOT NULL, op_deactivate INTEGER DEFAULT 1 NOT NULL, deprov_behavior TEXT DEFAULT 'DEACTIVATE' NOT NULL, scope_everyone INTEGER DEFAULT 0 NOT NULL, last_reconcile_at TEXT, drift_summary TEXT, retired_paths TEXT, inserted_at TEXT NOT NULL, updated_at TEXT NOT NULL, CONSTRAINT fk_scim_connections_application FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE, CONSTRAINT fk_scim_connections_dek FOREIGN KEY (token_dek_id) REFERENCES symmetric_cryptographic_key(id), UNIQUE (application_id));
CREATE TABLE scim_mappings (id INTEGER CONSTRAINT PK_SCIM_MAPPINGS PRIMARY KEY AUTOINCREMENT NOT NULL, connection_id INTEGER NOT NULL, idp_attribute TEXT NOT NULL, scim_path TEXT NOT NULL, position INTEGER NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_scim_mappings_connection FOREIGN KEY (connection_id) REFERENCES scim_connections(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_scim_mappings_path ON scim_mappings(connection_id, scim_path);
CREATE TABLE scim_scope_groups (id INTEGER CONSTRAINT PK_SCIM_SCOPE_GROUPS PRIMARY KEY AUTOINCREMENT NOT NULL, connection_id INTEGER NOT NULL, group_id INTEGER NOT NULL, sync_group INTEGER DEFAULT 0 NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_scim_scope_groups_group FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE, CONSTRAINT fk_scim_scope_groups_connection FOREIGN KEY (connection_id) REFERENCES scim_connections(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_scim_scope_groups ON scim_scope_groups(connection_id, group_id);
CREATE TABLE scim_scope_users (id INTEGER CONSTRAINT PK_SCIM_SCOPE_USERS PRIMARY KEY AUTOINCREMENT NOT NULL, connection_id INTEGER NOT NULL, user_id INTEGER NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT fk_scim_scope_users_connection FOREIGN KEY (connection_id) REFERENCES scim_connections(id) ON DELETE CASCADE, CONSTRAINT fk_scim_scope_users_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX uq_scim_scope_users ON scim_scope_users(connection_id, user_id);
CREATE TABLE scim_external_users (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                connection_id  INTEGER NOT NULL REFERENCES scim_connections(id) ON DELETE CASCADE,
                user_id        INTEGER REFERENCES users(id) ON DELETE SET NULL,
                external_id    TEXT    NOT NULL,
                user_name_sent TEXT    NOT NULL,
                last_sent_hash TEXT,
                last_synced_at TEXT,
                deactivated_at TEXT,
                inserted_at    TEXT    NOT NULL
            );
CREATE UNIQUE INDEX uq_scim_external_users_user ON scim_external_users(connection_id, user_id);
CREATE UNIQUE INDEX uq_scim_external_users_external ON scim_external_users(connection_id, external_id);
CREATE TABLE scim_external_groups (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                connection_id  INTEGER NOT NULL REFERENCES scim_connections(id) ON DELETE CASCADE,
                group_id       INTEGER REFERENCES groups(id) ON DELETE SET NULL,
                external_id    TEXT    NOT NULL,
                last_sent_hash TEXT,
                last_synced_at TEXT,
                inserted_at    TEXT    NOT NULL
            );
CREATE UNIQUE INDEX uq_scim_external_groups_group ON scim_external_groups(connection_id, group_id);
CREATE UNIQUE INDEX uq_scim_external_groups_external ON scim_external_groups(connection_id, external_id);
CREATE TABLE scim_jobs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                connection_id INTEGER NOT NULL REFERENCES scim_connections(id) ON DELETE CASCADE,
                kind          TEXT    NOT NULL,
                user_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
                group_id      INTEGER REFERENCES groups(id) ON DELETE SET NULL,
                subject_label TEXT    NOT NULL,
                external_id   TEXT,
                state         TEXT    NOT NULL DEFAULT 'QUEUED',
                run_after     TEXT    NOT NULL,
                attempt       INTEGER NOT NULL DEFAULT 0,
                last_error    TEXT,
                last_request  TEXT,
                last_response TEXT,
                inserted_at   TEXT    NOT NULL,
                finished_at   TEXT,
                -- A process that dies mid-job leaves the row RUNNING; the runner releases rows
                -- claimed longer ago than any run can legitimately last.
                claimed_at    TEXT
            );
CREATE INDEX ix_scim_jobs_due ON scim_jobs(connection_id, state, run_after);
CREATE INDEX ix_scim_jobs_connection_inserted ON scim_jobs(connection_id, inserted_at);
CREATE INDEX ix_scim_jobs_connection_user ON scim_jobs(connection_id, user_id);
CREATE INDEX ix_scim_jobs_connection_group ON scim_jobs(connection_id, group_id);
CREATE INDEX ix_scim_jobs_connection_external ON scim_jobs(connection_id, external_id);

--changeset Krzysztof Bogdan:org-003-custom-domain-primary logicalFilePath:changelog-org.xml
--md5 9:63b7e6004bad45368928870a7e07d122
--description addColumn tableName=custom_domains
ALTER TABLE custom_domains RENAME TO custom_domains_temporary;
CREATE TABLE custom_domains (host TEXT NOT NULL, created_at TEXT NOT NULL, primary_since TEXT, CONSTRAINT PK_CUSTOM_DOMAINS PRIMARY KEY (host));
INSERT INTO custom_domains (host,created_at) SELECT host,created_at FROM custom_domains_temporary;
DROP TABLE custom_domains_temporary;
REINDEX custom_domains;

--changeset Krzysztof Bogdan:org-004-backup logicalFilePath:changelog-org.xml
--md5 9:5ef485bf1c0a1e4333007a5a40550c47
--description createTable tableName=backup_events; createIndex indexName=ix_backup_events_occurred_at, tableName=backup_events; createTable tableName=import_keys
CREATE TABLE backup_events (id INTEGER CONSTRAINT PK_BACKUP_EVENTS PRIMARY KEY AUTOINCREMENT NOT NULL, kind TEXT NOT NULL, occurred_at TEXT NOT NULL, actor TEXT NOT NULL, encrypted INTEGER NOT NULL, recipient TEXT, bundle_version INTEGER NOT NULL);
CREATE INDEX ix_backup_events_occurred_at ON backup_events(occurred_at);
CREATE TABLE import_keys (id INTEGER CONSTRAINT PK_IMPORT_KEYS PRIMARY KEY AUTOINCREMENT NOT NULL, public_key TEXT NOT NULL, dek_id INTEGER NOT NULL, identity_ciphertext BLOB NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, CONSTRAINT fk_import_keys_dek FOREIGN KEY (dek_id) REFERENCES symmetric_cryptographic_key(id));

--changeset Mariusz Szymański:org-003-scim-sp-groups logicalFilePath:changelog-org.xml
--md5 9:a293ced2644f11911f2349ecc5b571e8
--description sql; createIndex indexName=uq_scim_sp_groups_external, tableName=scim_sp_groups; sql; sql; sql; sql; sql
CREATE TABLE scim_sp_groups (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                connection_id  INTEGER NOT NULL REFERENCES scim_connections(id) ON DELETE CASCADE,
                external_id    TEXT    NOT NULL,
                origin         TEXT    NOT NULL,
                name_sent      TEXT    NOT NULL,
                members_hash   TEXT,
                missing_since  TEXT,
                sp_name_seen   TEXT,
                seen_at        TEXT,
                renamed_since  TEXT,
                inserted_at    TEXT    NOT NULL
            );
CREATE UNIQUE INDEX uq_scim_sp_groups_external ON scim_sp_groups(connection_id, external_id);
ALTER TABLE scim_scope_groups ADD COLUMN sp_name text;
ALTER TABLE scim_scope_groups ADD COLUMN sp_group_id integer REFERENCES scim_sp_groups(id) ON DELETE SET NULL;
INSERT INTO scim_sp_groups (connection_id, external_id, origin, name_sent, inserted_at)
            SELECT e.connection_id, e.external_id, 'CREATED', coalesce(g.name, e.external_id), e.inserted_at
            FROM scim_external_groups e LEFT JOIN groups g ON g.id = e.group_id;
UPDATE scim_scope_groups SET sp_group_id = (
                SELECT s.id FROM scim_external_groups e
                JOIN scim_sp_groups s ON s.connection_id = e.connection_id AND s.external_id = e.external_id
                WHERE e.connection_id = scim_scope_groups.connection_id AND e.group_id = scim_scope_groups.group_id);
DROP TABLE scim_external_groups;

--changeset Mariusz Szymański:org-004-scim-group-tag logicalFilePath:changelog-org.xml
--md5 9:7b9d38ee58fb3a9054acf5ae07fc0578
--description sql; sql
ALTER TABLE scim_connections ADD COLUMN group_tag text;
UPDATE scim_connections SET group_tag = lower(hex(randomblob(8)));

--changeset Piotr Haraburda:org-005-two-factor logicalFilePath:changelog-org.xml
--md5 9:676eeabfaa7cf68d649178a45699aa5f
--description createTable tableName=mfa_totp_devices; createIndex indexName=ix_mfa_totp_devices_user, tableName=mfa_totp_devices; sql; createIndex indexName=ix_security_events_user_time, tableName=security_events; sql
CREATE TABLE mfa_totp_devices (id INTEGER CONSTRAINT PK_MFA_TOTP_DEVICES PRIMARY KEY AUTOINCREMENT NOT NULL, user_id INTEGER NOT NULL, name TEXT NOT NULL, secret_ciphertext BLOB NOT NULL, dek_id INTEGER NOT NULL, confirmed_at TEXT, last_used_step INTEGER DEFAULT 0 NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT, CONSTRAINT fk_mfa_totp_devices_dek FOREIGN KEY (dek_id) REFERENCES symmetric_cryptographic_key(id), CONSTRAINT fk_mfa_totp_devices_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE INDEX ix_mfa_totp_devices_user ON mfa_totp_devices(user_id);
CREATE TABLE security_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
                subject     TEXT,
                event_type  TEXT    NOT NULL,
                detail      TEXT,
                source_ip   TEXT,
                user_agent  TEXT,
                occurred_at TEXT    NOT NULL
            );
CREATE INDEX ix_security_events_user_time ON security_events(user_id, occurred_at);
ALTER TABLE user_tokens ADD COLUMN amr TEXT;

--changeset Piotr Haraburda:org-006-backup-codes logicalFilePath:changelog-org.xml
--md5 9:277edd0a60386fda2409fae01d982984
--description createTable tableName=mfa_backup_code_sets; createTable tableName=mfa_backup_codes; createIndex indexName=ix_mfa_backup_codes_fingerprint, tableName=mfa_backup_codes; createIndex indexName=ix_mfa_backup_codes_set, tableName=mfa_backup_codes
CREATE TABLE mfa_backup_code_sets (id INTEGER CONSTRAINT PK_MFA_BACKUP_CODE_SETS PRIMARY KEY AUTOINCREMENT NOT NULL, user_id INTEGER NOT NULL, salt BLOB NOT NULL, created_at TEXT NOT NULL, confirmed_at TEXT, CONSTRAINT fk_mfa_backup_code_sets_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, UNIQUE (user_id));
CREATE TABLE mfa_backup_codes (id INTEGER CONSTRAINT PK_MFA_BACKUP_CODES PRIMARY KEY AUTOINCREMENT NOT NULL, set_id INTEGER NOT NULL, fingerprint BLOB NOT NULL, used_at TEXT, CONSTRAINT fk_mfa_backup_codes_set FOREIGN KEY (set_id) REFERENCES mfa_backup_code_sets(id) ON DELETE CASCADE);
CREATE UNIQUE INDEX ix_mfa_backup_codes_fingerprint ON mfa_backup_codes(fingerprint, set_id);
CREATE INDEX ix_mfa_backup_codes_set ON mfa_backup_codes(set_id);

--changeset Krzysztof Bogdan:org-007-api-grants logicalFilePath:changelog-org.xml
--md5 9:95c5f37d25c78c424788336d63c86d4d
--description sql; sql; sql; sql; sql; sql; sql
CREATE TABLE device_authorizations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_code_hash BLOB NOT NULL UNIQUE,
                user_code TEXT NOT NULL,
                client_id TEXT NOT NULL,
                requested_scopes TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'REDEEMED')),
                approved_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                granted_scopes TEXT,
                request_ip TEXT NOT NULL,
                request_user_agent TEXT NOT NULL,
                interval_seconds INTEGER NOT NULL,
                last_polled_at TEXT,
                inserted_at TEXT NOT NULL,
                expires_at TEXT NOT NULL);
CREATE UNIQUE INDEX uq_device_authorizations_pending_code ON device_authorizations(user_code) WHERE status = 'PENDING';
CREATE TABLE api_grants (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                external_id TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                client_id TEXT NOT NULL,
                scopes TEXT NOT NULL,
                request_ip TEXT NOT NULL,
                request_user_agent TEXT NOT NULL,
                approved_at TEXT NOT NULL,
                last_used_at TEXT,
                expires_at TEXT NOT NULL,
                hard_expires_at TEXT NOT NULL,
                revoked_at TEXT);
CREATE INDEX ix_api_grants_user ON api_grants(user_id);
CREATE TABLE api_grant_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                grant_id INTEGER NOT NULL REFERENCES api_grants(id) ON DELETE CASCADE,
                token_hash BLOB NOT NULL UNIQUE,
                issued_at TEXT NOT NULL,
                used_at TEXT);
CREATE TABLE api_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                grant_id INTEGER NOT NULL REFERENCES api_grants(id) ON DELETE CASCADE,
                at TEXT NOT NULL,
                method TEXT NOT NULL,
                path_template TEXT NOT NULL,
                scope TEXT NOT NULL,
                status INTEGER NOT NULL,
                ip TEXT NOT NULL);
CREATE INDEX ix_api_usage_grant_at ON api_usage(grant_id, at);

--changeset Krzysztof Bogdan:org-008-group-external-id logicalFilePath:changelog-org.xml
--md5 9:5cc047f8249a817468adcf52b56d0221
--description sql; sql; sql; sql
ALTER TABLE groups ADD COLUMN external_id TEXT;
UPDATE groups SET external_id = upper(hex(randomblob(8)));
CREATE UNIQUE INDEX uq_groups_external_id ON groups(external_id);
CREATE TRIGGER trg_groups_external_id AFTER INSERT ON groups WHEN NEW.external_id IS NULL
            BEGIN
                UPDATE groups SET external_id = upper(hex(randomblob(8))) WHERE id = NEW.id;
            END;

--changeset Krzysztof Bogdan:org-009-device-approved-at logicalFilePath:changelog-org.xml
--md5 9:1b9d357cbfff81ab5752746f2295522c
--description sql
ALTER TABLE device_authorizations ADD COLUMN approved_at TEXT;

--changeset Krzysztof Bogdan:org-010-branding logicalFilePath:changelog-org.xml
--md5 9:fc615e13476decee75e9400c9134b9d0
--description sql
CREATE TABLE org_branding (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                app_name TEXT NOT NULL,
                title_prefix TEXT NOT NULL,
                dark_header_bg TEXT NOT NULL,
                dark_header_fg TEXT NOT NULL,
                light_header_bg TEXT NOT NULL,
                light_header_fg TEXT NOT NULL,
                dark_icon BLOB,
                dark_icon_type TEXT,
                light_icon BLOB,
                light_icon_type TEXT,
                updated_at TEXT NOT NULL);

--changeset Krzysztof Bogdan:org-011-auth-events-user-index logicalFilePath:changelog-org.xml
--md5 9:be9da0f10296eab518f10e4904f67cda
--description createIndex indexName=ix_app_auth_events_user_app, tableName=application_auth_events
CREATE INDEX ix_app_auth_events_user_app ON application_auth_events(user_id, application_id, occurred_at);

--changeset Krzysztof Bogdan:org-012-mail-log-recipient-index logicalFilePath:changelog-org.xml
--md5 9:a904e33e990fcf0e34cc8509d6884058
--description createIndex indexName=ix_mail_log_to_type, tableName=mail_log
CREATE INDEX ix_mail_log_to_type ON mail_log(to_address, mail_type, sent_at);

--changeset Igor Hercer:org-013-account-recovery logicalFilePath:changelog-org.xml
--md5 9:d7151a5fae6f9136708a9d040dbf9c2a
--description sql
CREATE TABLE org_account_recovery (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                password_reset INTEGER NOT NULL,
                reset_requires_second_factor INTEGER NOT NULL,
                reset_link_minutes INTEGER NOT NULL CHECK (reset_link_minutes IN (15, 30, 60)),
                email_two_step_reset INTEGER NOT NULL,
                notify_admins INTEGER NOT NULL,
                end_other_sessions INTEGER NOT NULL,
                notify_user INTEGER NOT NULL,
                updated_at TEXT NOT NULL);

--changeset Igor Hercer:org-013-delegations logicalFilePath:changelog-org.xml
--md5 9:c270865d0bdb2f7fd0b6b67154d15e71
--description sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql
CREATE TABLE delegation_policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                mode TEXT NOT NULL DEFAULT 'OFF'
                    CHECK (mode IN ('OFF','ADMIN_ONLY','USER_WITH_APPROVAL','USER_FREE')),
                max_days INTEGER NOT NULL DEFAULT 30 CHECK (max_days BETWEEN 1 AND 365),
                require_mfa INTEGER NOT NULL DEFAULT 1 CHECK (require_mfa IN (0,1)),
                notify_owner INTEGER NOT NULL DEFAULT 1 CHECK (notify_owner IN (0,1)),
                actor_claim INTEGER NOT NULL DEFAULT 0 CHECK (actor_claim IN (0,1)),
                updated_at TEXT NOT NULL);
CREATE TABLE delegation_protected_groups (
                group_id INTEGER PRIMARY KEY REFERENCES groups(id) ON DELETE CASCADE,
                inserted_at TEXT NOT NULL);
INSERT INTO delegation_protected_groups (group_id, inserted_at)
            SELECT id, strftime('%Y-%m-%dT%H:%M:%S.000000000Z', 'now') FROM groups
            WHERE builtin_kind IN ('OWNERS', 'ADMINS');
ALTER TABLE applications ADD COLUMN allow_delegation INTEGER NOT NULL DEFAULT 0
                CHECK (allow_delegation IN (0,1));
CREATE TABLE delegations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                delegate_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
                starts_at TEXT NOT NULL,
                ends_at TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('PENDING','ACTIVE','REJECTED','REVOKED','EXPIRED')),
                reason TEXT,
                created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                decided_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                decided_at TEXT,
                ended_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                ended_at TEXT,
                inserted_at TEXT NOT NULL,
                CHECK (owner_user_id <> delegate_user_id),
                CHECK (ends_at > starts_at));
CREATE INDEX ix_delegations_delegate ON delegations(delegate_user_id, status);
CREATE INDEX ix_delegations_owner ON delegations(owner_user_id, status);
CREATE INDEX ix_delegations_app ON delegations(application_id, status);
CREATE TABLE delegation_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                delegation_id INTEGER REFERENCES delegations(id) ON DELETE SET NULL,
                event_type TEXT NOT NULL CHECK (event_type IN
                    ('CREATED','APPROVED','REJECTED','REVOKED','EXPIRED','SIGNED_IN_AS')),
                actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                owner_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                delegate_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                application_id INTEGER REFERENCES applications(id) ON DELETE SET NULL,
                source_ip TEXT,
                ray_id TEXT,
                detail TEXT,
                occurred_at TEXT NOT NULL);
CREATE INDEX ix_delegation_events_occurred ON delegation_events(occurred_at);
CREATE INDEX ix_delegation_events_owner ON delegation_events(owner_user_id, occurred_at);
CREATE INDEX ix_delegation_events_delegate ON delegation_events(delegate_user_id, occurred_at);
ALTER TABLE oidc_authorization_codes
                ADD COLUMN delegation_id INTEGER REFERENCES delegations(id) ON DELETE CASCADE;
ALTER TABLE oidc_refresh_tokens
                ADD COLUMN delegation_id INTEGER REFERENCES delegations(id) ON DELETE CASCADE;
ALTER TABLE oidc_sessions ADD COLUMN delegation_id INTEGER;
ALTER TABLE federated_sp_sessions ADD COLUMN delegation_id INTEGER;
ALTER TABLE application_auth_events
                ADD COLUMN acting_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE application_auth_events
                ADD COLUMN delegated INTEGER NOT NULL DEFAULT 0 CHECK (delegated IN (0,1));
CREATE INDEX ix_refresh_tokens_delegation ON oidc_refresh_tokens(delegation_id)
            WHERE delegation_id IS NOT NULL;
CREATE INDEX ix_oidc_sessions_delegation ON oidc_sessions(delegation_id)
            WHERE delegation_id IS NOT NULL AND terminated_at IS NULL;
CREATE INDEX ix_federated_sessions_delegation ON federated_sp_sessions(delegation_id)
            WHERE delegation_id IS NOT NULL AND terminated_at IS NULL;
CREATE INDEX ix_oidc_sessions_sid ON oidc_sessions(sid, oidc_client_id);
DROP INDEX uq_oidc_session_open;
CREATE UNIQUE INDEX uq_oidc_session_open
            ON oidc_sessions(oidc_client_id, session_token_id, IFNULL(delegation_id, 0))
            WHERE terminated_at IS NULL;
CREATE INDEX ix_oidc_codes_delegation ON oidc_authorization_codes(delegation_id)
            WHERE delegation_id IS NOT NULL;
ALTER TABLE slo_cascades ADD COLUMN session_index TEXT;
ALTER TABLE federated_sp_sessions ADD COLUMN actor_session_index TEXT;
CREATE INDEX ix_federated_sessions_actor_index ON federated_sp_sessions(actor_session_index)
            WHERE actor_session_index IS NOT NULL;
CREATE INDEX ix_delegations_status ON delegations(status, ends_at);
DELETE FROM slo_cascades;
ALTER TABLE slo_cascades RENAME COLUMN attempted_application_ids TO attempted_session_ids;
CREATE INDEX ix_app_auth_events_acting ON application_auth_events(acting_user_id)
            WHERE acting_user_id IS NOT NULL;
CREATE INDEX ix_delegation_events_delegation ON delegation_events(delegation_id)
            WHERE delegation_id IS NOT NULL;
CREATE INDEX ix_delegation_events_actor ON delegation_events(actor_user_id)
            WHERE actor_user_id IS NOT NULL;
CREATE INDEX ix_delegation_events_application ON delegation_events(application_id)
            WHERE application_id IS NOT NULL;
CREATE INDEX ix_delegations_created_by ON delegations(created_by_user_id)
            WHERE created_by_user_id IS NOT NULL;
CREATE INDEX ix_delegations_decided_by ON delegations(decided_by_user_id)
            WHERE decided_by_user_id IS NOT NULL;
CREATE INDEX ix_delegations_ended_by ON delegations(ended_by_user_id)
            WHERE ended_by_user_id IS NOT NULL;
CREATE INDEX ix_delegation_events_address ON delegation_events(occurred_at)
            WHERE source_ip IS NOT NULL OR ray_id IS NOT NULL;

--changeset Igor Hercer:org-014-delegated-consent logicalFilePath:changelog-org.xml
--md5 9:3a226e0cdd61f92be780087a7d63035c
--description sql; sql; sql; sql; sql
ALTER TABLE oidc_consents ADD COLUMN acting_for_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE;
DROP INDEX uq_oidc_consent_client_user;
CREATE UNIQUE INDEX uq_oidc_consent_client_user ON oidc_consents(oidc_client_id, user_id)
            WHERE acting_for_user_id IS NULL;
CREATE UNIQUE INDEX uq_oidc_consent_client_user_acting
            ON oidc_consents(oidc_client_id, user_id, acting_for_user_id)
            WHERE acting_for_user_id IS NOT NULL;
CREATE INDEX ix_oidc_consent_acting_for ON oidc_consents(acting_for_user_id)
            WHERE acting_for_user_id IS NOT NULL;

--changeset Krzysztof Surdacki:org-015-group-external-id-required logicalFilePath:changelog-org.xml
--md5 9:c776fc122709fea44d738dad2740f89f
--description sql; sql; sql
DROP TRIGGER trg_groups_external_id;
CREATE TRIGGER trg_groups_external_id_insert BEFORE INSERT ON groups WHEN NEW.external_id IS NULL
            BEGIN
                SELECT RAISE(ABORT, 'groups.external_id is required');
            END;
CREATE TRIGGER trg_groups_external_id_update BEFORE UPDATE OF external_id ON groups
                WHEN NEW.external_id IS NULL
            BEGIN
                SELECT RAISE(ABORT, 'groups.external_id is required');
            END;

--changeset Igor Hercer:org-016-group-memberships-added-index logicalFilePath:changelog-org.xml
--md5 9:e34edd8c6d4028544fc4a336ac5a04fc
--description createIndex indexName=ix_group_memberships_group_added, tableName=group_memberships
CREATE INDEX ix_group_memberships_group_added ON group_memberships(group_id, inserted_at);

--changeset Piotr Haraburda:org-017-security-keys logicalFilePath:changelog-org.xml
--md5 9:f85db49e7d79612084c96bf499647930
--description sql; createIndex indexName=ix_mfa_webauthn_credentials_user, tableName=mfa_webauthn_credentials; sql; createIndex indexName=ix_mfa_challenges_user, tableName=mfa_challenges
CREATE TABLE mfa_webauthn_credentials (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name            TEXT    NOT NULL,
                rp_id           TEXT    NOT NULL,
                credential_id   BLOB    NOT NULL UNIQUE,
                public_key_cose BLOB    NOT NULL,
                sign_count      INTEGER NOT NULL,
                transports      TEXT    NOT NULL,
                backup_eligible INTEGER NOT NULL,
                backup_state    INTEGER NOT NULL,
                created_at      TEXT    NOT NULL,
                last_used_at    TEXT
            );
CREATE INDEX ix_mfa_webauthn_credentials_user ON mfa_webauthn_credentials(user_id);
CREATE TABLE mfa_challenges (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                binding      BLOB    NOT NULL UNIQUE,
                request_json TEXT    NOT NULL,
                created_at   TEXT    NOT NULL
            );
CREATE INDEX ix_mfa_challenges_user ON mfa_challenges(user_id);

--changeset Piotr Haraburda:org-018-saml-mfa-context-class logicalFilePath:changelog-org.xml
--md5 9:b9320d43c8b7b12085971fb27314e972
--description sql
ALTER TABLE saml_configs ADD COLUMN mfa_context_class TEXT NOT NULL DEFAULT 'REFEDS_MFA';

--changeset Krzysztof Surdacki:org-016-vault logicalFilePath:changelog-org.xml
--md5 9:49a05c24da787119444ad259faf80ec1
--description sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql; sql
CREATE TABLE vault_user_mek (
                id          TEXT    PRIMARY KEY,
                owner_id    INTEGER NOT NULL REFERENCES users(id),
                inserted_at TEXT    NOT NULL,
                retired_at  TEXT
            );
CREATE UNIQUE INDEX ak_vault_user_mek_current ON vault_user_mek(owner_id) WHERE retired_at IS NULL;
CREATE TABLE vault_user_mek_wrap (
                id                  TEXT PRIMARY KEY,
                owner_mek_id        TEXT NOT NULL REFERENCES vault_user_mek(id) ON DELETE RESTRICT,
                inserted_at         TEXT NOT NULL,
                last_used_at        TEXT,
                wrapping_type       TEXT NOT NULL CHECK (wrapping_type IN ('password', 'passkey', 'device', 'recovery')),
                wrapping_kdf_params TEXT,
                wrapper_ref         TEXT,
                wrapper_name        TEXT,
                wrapped_key         BLOB NOT NULL,
                CHECK ((wrapper_ref IS NOT NULL) = (wrapping_type IN ('passkey', 'device'))),
                CHECK ((wrapping_kdf_params IS NOT NULL) = (wrapping_type IN ('password', 'passkey')))
            );
CREATE UNIQUE INDEX ak_vault_user_mek_wrap ON vault_user_mek_wrap(owner_mek_id, wrapping_type,
                coalesce(wrapper_ref, ''));
CREATE TABLE vault_user_signing_public_key (
                key_id            TEXT PRIMARY KEY,
                owner_external_id TEXT NOT NULL,
                inserted_at       TEXT NOT NULL,
                retired_at        TEXT,
                public_key        BLOB NOT NULL
            );
CREATE UNIQUE INDEX ak_vault_user_signing_public_key_current
                ON vault_user_signing_public_key(owner_external_id) WHERE retired_at IS NULL;
CREATE TABLE vault_user_signing_key_seed (
                key_id           TEXT PRIMARY KEY REFERENCES vault_user_signing_public_key(key_id) ON DELETE RESTRICT,
                owner_mek_id     TEXT NOT NULL REFERENCES vault_user_mek(id) ON DELETE RESTRICT,
                wrapped_key_seed BLOB NOT NULL
            );
CREATE TABLE vault_user_encryption_public_key (
                key_id               TEXT PRIMARY KEY,
                owner_external_id    TEXT NOT NULL,
                inserted_at          TEXT NOT NULL,
                retired_at           TEXT,
                owner_signing_key_id TEXT NOT NULL
                    REFERENCES vault_user_signing_public_key(key_id) ON DELETE RESTRICT,
                owner_signature      BLOB NOT NULL,
                public_key           BLOB NOT NULL
            );
CREATE UNIQUE INDEX ak_vault_user_encryption_public_key_current
                ON vault_user_encryption_public_key(owner_external_id) WHERE retired_at IS NULL;
CREATE TABLE vault_user_encryption_key_seed (
                key_id           TEXT PRIMARY KEY
                    REFERENCES vault_user_encryption_public_key(key_id) ON DELETE RESTRICT,
                owner_mek_id     TEXT NOT NULL REFERENCES vault_user_mek(id) ON DELETE RESTRICT,
                wrapped_key_seed BLOB NOT NULL
            );
CREATE TABLE vault_user_trusted_peer (
                owner_signing_key_id TEXT NOT NULL REFERENCES vault_user_signing_public_key(key_id) ON DELETE RESTRICT,
                peer_signing_key_id  TEXT NOT NULL REFERENCES vault_user_signing_public_key(key_id) ON DELETE RESTRICT,
                inserted_at          TEXT NOT NULL,
                owner_signature      BLOB NOT NULL,
                PRIMARY KEY (owner_signing_key_id, peer_signing_key_id)
            );
CREATE TABLE vault_entry (
                id TEXT PRIMARY KEY
            );
CREATE TABLE vault_entry_version (
                entry_id                                TEXT    NOT NULL REFERENCES vault_entry(id) ON DELETE RESTRICT,
                version_number                          INTEGER NOT NULL,
                creator_signing_key_id                  TEXT    NOT NULL
                    REFERENCES vault_user_signing_public_key(key_id) ON DELETE RESTRICT,
                inserted_at                             TEXT    NOT NULL,
                previous_version_number                 INTEGER,
                rotation_required_since                 TEXT,
                entry_version_key_commitment            BLOB    NOT NULL,
                encrypted_index                   BLOB    NOT NULL,
                encrypted_index_creator_signature BLOB    NOT NULL,
                encrypted_body                       BLOB,
                encrypted_body_creator_signature     BLOB    NOT NULL,
                PRIMARY KEY (entry_id, version_number),
                UNIQUE (entry_id, previous_version_number),
                FOREIGN KEY (entry_id, previous_version_number)
                    REFERENCES vault_entry_version(entry_id, version_number) ON DELETE RESTRICT,
                -- IS, not =: a NULL comparison would make the CHECK pass for a version 2 with no previous.
                CHECK (version_number >= 1 AND previous_version_number
                    IS (CASE WHEN version_number = 1 THEN NULL ELSE version_number - 1 END))
            );
CREATE TABLE vault_entry_version_key (
                entry_id               TEXT    NOT NULL,
                entry_version_number   INTEGER NOT NULL,
                owner_mek_id           TEXT    NOT NULL REFERENCES vault_user_mek(id) ON DELETE RESTRICT,
                inserted_at            TEXT    NOT NULL,
                entry_version_key_wrap BLOB    NOT NULL,
                PRIMARY KEY (entry_id, entry_version_number, owner_mek_id),
                FOREIGN KEY (entry_id, entry_version_number)
                    REFERENCES vault_entry_version(entry_id, version_number) ON DELETE RESTRICT
            ) WITHOUT ROWID;
CREATE INDEX ix_vault_entry_version_key_mek ON vault_entry_version_key(owner_mek_id);
CREATE TABLE vault_entry_version_blob (
                entry_id             TEXT    NOT NULL,
                entry_version_number INTEGER NOT NULL,
                blob_sha256          BLOB    NOT NULL CHECK (length(blob_sha256) = 32),
                PRIMARY KEY (entry_id, entry_version_number, blob_sha256),
                FOREIGN KEY (entry_id, entry_version_number)
                    REFERENCES vault_entry_version(entry_id, version_number) ON DELETE RESTRICT
            ) WITHOUT ROWID;
CREATE INDEX ix_vault_entry_version_blob_sha256 ON vault_entry_version_blob(blob_sha256);
CREATE TABLE vault_entry_access (
                id                    TEXT PRIMARY KEY,
                entry_id              TEXT NOT NULL REFERENCES vault_entry(id) ON DELETE RESTRICT,
                grantee_type          TEXT NOT NULL CHECK (grantee_type IN ('group', 'user')),
                grantee_external_id   TEXT NOT NULL,
                access_level          TEXT NOT NULL CHECK (access_level IN ('none', 'read', 'write', 'manage')),
                inserted_at           TEXT NOT NULL,
                retired_at            TEXT,
                author_signing_key_id TEXT NOT NULL REFERENCES vault_user_signing_public_key(key_id) ON DELETE RESTRICT,
                author_signature      BLOB,
                CHECK ((retired_at IS NULL) = (author_signature IS NOT NULL))
            );
CREATE UNIQUE INDEX ak_vault_entry_access_current
                ON vault_entry_access(entry_id, grantee_type, grantee_external_id) WHERE retired_at IS NULL;
CREATE INDEX ix_vault_entry_access_grantee ON vault_entry_access(grantee_type, grantee_external_id)
                WHERE retired_at IS NULL;
CREATE TABLE vault_entry_version_share (
                id                          TEXT    PRIMARY KEY,
                entry_id                    TEXT    NOT NULL,
                entry_version_number        INTEGER NOT NULL,
                recipient_encryption_key_id TEXT    NOT NULL
                    REFERENCES vault_user_encryption_public_key(key_id) ON DELETE RESTRICT,
                sharer_signing_key_id       TEXT    NOT NULL
                    REFERENCES vault_user_signing_public_key(key_id) ON DELETE RESTRICT,
                inserted_at                 TEXT    NOT NULL,
                consumed_at                 TEXT,
                sharer_signature            BLOB    NOT NULL,
                UNIQUE (id, recipient_encryption_key_id),
                FOREIGN KEY (entry_id, entry_version_number)
                    REFERENCES vault_entry_version(entry_id, version_number) ON DELETE RESTRICT
            );
CREATE INDEX ix_vault_entry_version_share_recipient
                ON vault_entry_version_share(recipient_encryption_key_id);
CREATE TABLE vault_entry_version_share_envelope (
                share_id                    TEXT PRIMARY KEY,
                recipient_encryption_key_id TEXT NOT NULL
                    REFERENCES vault_user_encryption_key_seed(key_id) ON DELETE RESTRICT,
                wrapped_entry_version_key   BLOB NOT NULL,
                FOREIGN KEY (share_id, recipient_encryption_key_id)
                    REFERENCES vault_entry_version_share(id, recipient_encryption_key_id) ON DELETE CASCADE
            );

--changeset Krzysztof Surdacki:org-020-vault-folder-layout logicalFilePath:changelog-org.xml
--md5 9:74f8b962313ed8ae24482ef76687b68f
--description sql
CREATE TABLE vault_user_folder_layout (
                owner_mek_id     TEXT    NOT NULL REFERENCES vault_user_mek(id) ON DELETE RESTRICT,
                revision_number  INTEGER NOT NULL CHECK (revision_number >= 1),
                inserted_at      TEXT    NOT NULL,
                encrypted_layout BLOB    NOT NULL,
                PRIMARY KEY (owner_mek_id, revision_number)
            );

--changeset Piotr Haraburda:org-019-two-step-policy logicalFilePath:changelog-org.xml
--md5 9:cbaab1d923defac6c8fac9c7bbf45d48
--description sql; sql; sql; sql
CREATE TABLE org_two_step_policy (
                id          INTEGER PRIMARY KEY CHECK (id = 1),
                requirement TEXT    NOT NULL CHECK (requirement IN ('OFF', 'OPTIONAL', 'ADMINS', 'EVERYONE')),
                grace_days  INTEGER NOT NULL CHECK (grace_days IN (0, 3, 7, 14, 30)),
                updated_at  TEXT    NOT NULL);
ALTER TABLE groups ADD COLUMN require_two_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN two_step_deadline TEXT;
ALTER TABLE users ADD COLUMN two_step_skipped_at TEXT;

--changeset Piotr Haraburda:org-021-webauthn-key-kind logicalFilePath:changelog-org.xml
--md5 9:48478f1f18c8c94f89f194c9a4f1aa88
--description sql
ALTER TABLE mfa_webauthn_credentials ADD COLUMN kind TEXT NOT NULL DEFAULT 'SECURITY_KEY';

--changeset Piotr Haraburda:org-022-two-step-for-applications logicalFilePath:changelog-org.xml
--md5 9:b1835c27aba9878804194218c8667a8c
--description sql; sql; sql
ALTER TABLE applications ADD COLUMN require_two_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE oidc_authorization_codes ADD COLUMN multi_factor_acr TEXT NOT NULL
                DEFAULT 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';
ALTER TABLE oidc_refresh_tokens ADD COLUMN multi_factor_acr TEXT NOT NULL
                DEFAULT 'http://schemas.openid.net/pape/policies/2007/06/multi-factor';

--changeset Igor Hercer:org-023-profile-full-name logicalFilePath:changelog-org.xml
--md5 9:c0deb585a3d9501d0d8f6fb6f584eca7
--description sql; sql
ALTER TABLE user_profiles ADD COLUMN first_last TEXT GENERATED ALWAYS AS (NULLIF(trim(
                trim(COALESCE(first_name, '')) || ' ' || trim(COALESCE(last_name, ''))), '')) VIRTUAL;
ALTER TABLE user_profiles ADD COLUMN full_name TEXT GENERATED ALWAYS AS (
                COALESCE(NULLIF(trim(display_name), ''), first_last)) VIRTUAL;

--changeset Mariusz Szymański:org-024-user-photos logicalFilePath:changelog-org.xml
--md5 9:86cf59dd3f6659a82fe50b74999f4168
--description sql
CREATE TABLE user_photos (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
                jpeg BLOB NOT NULL,
                created_at TEXT NOT NULL);

--changeset Mariusz Szymański:org-025-avatar-settings logicalFilePath:changelog-org.xml
--md5 9:d6b97206a46d4ad2d677941c9de4b42f
--description sql
CREATE TABLE avatar_settings (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                style TEXT NOT NULL,
                updated_at TEXT NOT NULL);

--changeset Mariusz Szymański:org-026-oidc-dynamic-registration logicalFilePath:changelog-org.xml
ALTER TABLE oidc_clients ADD COLUMN initiate_login_uri TEXT;
ALTER TABLE oidc_clients ADD COLUMN registration_token_hash BLOB;
CREATE TABLE oidc_registration_policy (
                id                        INTEGER PRIMARY KEY CHECK (id = 1),
                initial_access_token_hash BLOB    NOT NULL,
                updated_at                TEXT    NOT NULL);
