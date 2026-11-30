--liquibase formatted sql

--changeset Krzysztof Bogdan:node-001-custom-domain-index logicalFilePath:changelog-node.xml
--md5 9:6a0dd9b601374fbe9649e75a3c419f4d
--description createTable tableName=custom_domain_index
CREATE TABLE custom_domain_index (host TEXT NOT NULL, slug TEXT NOT NULL, inserted_at TEXT NOT NULL, CONSTRAINT PK_CUSTOM_DOMAIN_INDEX PRIMARY KEY (host));

--changeset Krzysztof Bogdan:node-002-certificates logicalFilePath:changelog-node.xml
--md5 9:1fc5fb9203bcec9dd3f45ba42ff9b960
--description createTable tableName=node_certificate; createTable tableName=node_acme_account
CREATE TABLE node_certificate (alias TEXT NOT NULL, wrapped_key BLOB NOT NULL, chain_pem TEXT NOT NULL, not_after TEXT NOT NULL, sans TEXT NOT NULL, issued_at TEXT NOT NULL, CONSTRAINT PK_NODE_CERTIFICATE PRIMARY KEY (alias));
CREATE TABLE node_acme_account (id INTEGER NOT NULL, wrapped_key BLOB NOT NULL, public_key BLOB NOT NULL, account_url TEXT NOT NULL, created_at TEXT NOT NULL, CONSTRAINT PK_NODE_ACME_ACCOUNT PRIMARY KEY (id));

--changeset Krzysztof Bogdan:node-003-acme-account-directory logicalFilePath:changelog-node.xml
--md5 9:2f2ede05a11973cec380dc93b1d5db47
--description dropTable tableName=node_acme_account; createTable tableName=node_acme_account
DROP TABLE node_acme_account;
CREATE TABLE node_acme_account (id INTEGER NOT NULL, wrapped_key BLOB NOT NULL, public_key BLOB NOT NULL, account_url TEXT NOT NULL, directory TEXT NOT NULL, created_at TEXT NOT NULL, CONSTRAINT PK_NODE_ACME_ACCOUNT PRIMARY KEY (id));

--changeset Krzysztof Bogdan:node-004-certificate-directory logicalFilePath:changelog-node.xml
--md5 9:9466ad5f1e46f31eaf76f4d9359481be
--description dropTable tableName=node_certificate; createTable tableName=node_certificate
DROP TABLE node_certificate;
CREATE TABLE node_certificate (alias TEXT NOT NULL, wrapped_key BLOB NOT NULL, chain_pem TEXT NOT NULL, not_after TEXT NOT NULL, sans TEXT NOT NULL, directory TEXT NOT NULL, issued_at TEXT NOT NULL, CONSTRAINT PK_NODE_CERTIFICATE PRIMARY KEY (alias));

--changeset Krzysztof Bogdan:node-005-spent-challenge logicalFilePath:changelog-node.xml
--md5 9:cfdb748e4a07597184a31ce440ca11e1
--description createTable tableName=spent_challenge
CREATE TABLE spent_challenge (challenge TEXT NOT NULL, expires_at TEXT NOT NULL, CONSTRAINT PK_SPENT_CHALLENGE PRIMARY KEY (challenge));

--changeset Krzysztof Bogdan:node-006-custom-domain-primary logicalFilePath:changelog-node.xml
--md5 9:8fe032ef7f6e57ca1896e4744fa892e2
--description dropTable tableName=custom_domain_index; createTable tableName=custom_domain_index
DROP TABLE custom_domain_index;
CREATE TABLE custom_domain_index (host TEXT NOT NULL, slug TEXT NOT NULL, inserted_at TEXT NOT NULL, is_primary INTEGER DEFAULT 0 NOT NULL, CONSTRAINT PK_CUSTOM_DOMAIN_INDEX PRIMARY KEY (host), CONSTRAINT uq_custom_domain_index_slug UNIQUE (slug));

--changeset Krzysztof Bogdan:node-007-slug-pool logicalFilePath:changelog-node.xml
--md5 9:ba70a11adac215b60c18a2fbc40f3cd6
--description createTable tableName=slug_pool
CREATE TABLE slug_pool (slug TEXT NOT NULL, region TEXT NOT NULL, dns_record_id INTEGER, created_at TEXT NOT NULL, CONSTRAINT PK_SLUG_POOL PRIMARY KEY (slug));

--changeset Daniel Siara:node-008-instance-license logicalFilePath:changelog-node.xml
CREATE TABLE instance_license (id INTEGER NOT NULL CHECK (id = 1), first_started_at TEXT NOT NULL, latest_seen_at TEXT NOT NULL, license TEXT, last_check_at TEXT, last_check_status TEXT, CONSTRAINT PK_INSTANCE_LICENSE PRIMARY KEY (id));

--changeset Daniel Siara:node-009-organization-license logicalFilePath:changelog-node.xml
CREATE TABLE organization_license (slug TEXT NOT NULL, first_started_at TEXT NOT NULL, latest_seen_at TEXT NOT NULL, license TEXT, last_check_at TEXT, last_check_status TEXT, CONSTRAINT PK_ORGANIZATION_LICENSE PRIMARY KEY (slug));

--changeset Daniel Siara:node-010-organization-billing logicalFilePath:changelog-node.xml
CREATE TABLE organization_billing (slug TEXT NOT NULL PRIMARY KEY, payment_method TEXT NOT NULL CHECK (payment_method IN ('card','transfer')), legal_name TEXT NOT NULL, tax_id TEXT, address TEXT NOT NULL, country TEXT NOT NULL, billing_email TEXT NOT NULL, purchase_order TEXT, completed_at TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL);

--changeset Daniel Siara:node-011-organization-billing-period logicalFilePath:changelog-node.xml
CREATE TABLE organization_billing_period (slug TEXT NOT NULL, starts_at TEXT NOT NULL, ends_at TEXT NOT NULL, seats INTEGER NOT NULL, measured_at TEXT NOT NULL, PRIMARY KEY (slug, starts_at));

--changeset Daniel Siara:node-012-organization-license-billing logicalFilePath:changelog-node.xml
ALTER TABLE organization_license ADD COLUMN trial_notice_closed_at TEXT;
ALTER TABLE organization_license ADD COLUMN license_valid_from TEXT;
ALTER TABLE organization_license ADD COLUMN license_valid_until TEXT;
ALTER TABLE organization_license ADD COLUMN license_term_subject TEXT;

--changeset Daniel Siara:node-013-organization-license-pending logicalFilePath:changelog-node.xml
ALTER TABLE organization_license ADD COLUMN pending_license TEXT;
ALTER TABLE organization_license ADD COLUMN pending_valid_from TEXT;
ALTER TABLE organization_license ADD COLUMN pending_valid_until TEXT;
ALTER TABLE organization_license ADD COLUMN pending_term_subject TEXT;

--changeset Daniel Siara:node-014-installation logicalFilePath:changelog-node.xml
CREATE TABLE installation (id TEXT NOT NULL, CONSTRAINT PK_INSTALLATION PRIMARY KEY (id));

--changeset Daniel Siara:node-015-stats logicalFilePath:changelog-node.xml
CREATE TABLE stats_day (day TEXT NOT NULL, body TEXT NOT NULL, taken_at TEXT NOT NULL, CONSTRAINT PK_STATS_DAY PRIMARY KEY (day));
CREATE TABLE stats_org_day (day TEXT NOT NULL, slug TEXT NOT NULL, plan TEXT NOT NULL, CONSTRAINT PK_STATS_ORG_DAY PRIMARY KEY (day, slug));

--changeset Daniel Siara:node-017-organization-deletion logicalFilePath:changelog-node.xml
CREATE TABLE organization_deletion (slug TEXT NOT NULL PRIMARY KEY, requested_at TEXT NOT NULL, requested_by INTEGER NOT NULL, delete_after TEXT NOT NULL);

--changeset Daniel Siara:node-018-organization-agreement logicalFilePath:changelog-node.xml
CREATE TABLE organization_agreement (seq INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, document TEXT NOT NULL, page_id TEXT NOT NULL, version INTEGER NOT NULL, sha256 TEXT NOT NULL, draft INTEGER NOT NULL, accepted_at TEXT NOT NULL, accepted_by TEXT, via TEXT NOT NULL, organization_deleted_at TEXT);
CREATE INDEX organization_agreement_slug ON organization_agreement (slug, organization_deleted_at);
