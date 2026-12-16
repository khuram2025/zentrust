-- ZenTrust controller schema, version 1.
-- Times are Unix seconds (BIGINT). Overlay addresses are IPv4 as BIGINT.

CREATE TABLE users (
    id              UUID PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL DEFAULT '',
    password_hash   TEXT,
    -- must change the password at next sign-in
    password_reset  BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret     BYTEA,
    totp_pending    BYTEA,
    totp_last_step  BIGINT NOT NULL DEFAULT 0,
    -- owner, network_admin, policy_admin, helpdesk, auditor; NULL = not an admin
    admin_role      TEXT,
    disabled        BOOLEAN NOT NULL DEFAULT FALSE,
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    BIGINT NOT NULL DEFAULT 0,
    created_at      BIGINT NOT NULL
);

CREATE TABLE groups (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    created_at  BIGINT NOT NULL
);

CREATE TABLE group_members (
    group_name TEXT NOT NULL REFERENCES groups(name) ON DELETE CASCADE ON UPDATE CASCADE,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_name, user_id)
);

CREATE TABLE devices (
    id            UUID PRIMARY KEY,
    name          TEXT NOT NULL,
    user_id       UUID REFERENCES users(id) ON DELETE CASCADE,
    os            TEXT NOT NULL DEFAULT '',
    wg_key        BYTEA NOT NULL UNIQUE,
    disco_key     BYTEA NOT NULL,
    identity_key  BYTEA NOT NULL UNIQUE,
    overlay_ip    BIGINT NOT NULL UNIQUE,
    tags          TEXT[] NOT NULL DEFAULT '{}',
    state         TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'revoked')),
    setup_key_id  UUID,
    created_at    BIGINT NOT NULL,
    approved_at   BIGINT,
    last_seen     BIGINT
);

CREATE TABLE setup_keys (
    id           UUID PRIMARY KEY,
    name         TEXT NOT NULL,
    secret_hash  BYTEA NOT NULL,
    tags         TEXT[] NOT NULL DEFAULT '{}',
    reusable     BOOLEAN NOT NULL,
    uses         INTEGER NOT NULL DEFAULT 0,
    expires_at   BIGINT NOT NULL,
    revoked      BOOLEAN NOT NULL DEFAULT FALSE,
    created_by   UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at   BIGINT NOT NULL
);

CREATE TABLE rules (
    id         UUID PRIMARY KEY,
    name       TEXT NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    position   INTEGER NOT NULL DEFAULT 0,
    src        TEXT[] NOT NULL,
    dst        TEXT[] NOT NULL,
    ports      TEXT[] NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE TABLE sessions (
    token_hash  BYTEA PRIMARY KEY,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mfa_ok      BOOLEAN NOT NULL,
    created_at  BIGINT NOT NULL,
    last_seen   BIGINT NOT NULL,
    expires_at  BIGINT NOT NULL
);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value JSONB NOT NULL
);

-- Tamper-evident audit trail: each entry's hash covers the previous hash.
CREATE TABLE audit_log (
    seq        BIGSERIAL PRIMARY KEY,
    at         BIGINT NOT NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL,
    detail     JSONB NOT NULL,
    prev_hash  BYTEA NOT NULL,
    hash       BYTEA NOT NULL
);
