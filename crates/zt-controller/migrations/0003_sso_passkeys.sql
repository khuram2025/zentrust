-- ZenTrust controller schema, version 3: SSO, passkeys, browser enrolment.

-- OpenID Connect sign-ins in progress (state is stored hashed).
CREATE TABLE oidc_logins (
    state_hash  BYTEA PRIMARY KEY,
    nonce       TEXT NOT NULL,
    verifier    TEXT NOT NULL,
    created_at  BIGINT NOT NULL
);

-- Passkeys (WebAuthn credentials).
CREATE TABLE passkeys (
    id          BYTEA PRIMARY KEY,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    -- COSE algorithm: -7 ES256, -8 EdDSA
    alg         INTEGER NOT NULL,
    public_key  BYTEA NOT NULL,
    sign_count  BIGINT NOT NULL DEFAULT 0,
    created_at  BIGINT NOT NULL,
    last_used   BIGINT
);
CREATE INDEX passkeys_user ON passkeys (user_id);

-- Outstanding WebAuthn challenges (single use, stored hashed).
CREATE TABLE webauthn_challenges (
    challenge_hash BYTEA PRIMARY KEY,
    user_id        UUID REFERENCES users(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL CHECK (kind IN ('register', 'login')),
    created_at     BIGINT NOT NULL
);

-- Devices waiting for a signed-in user to claim them by code.
CREATE TABLE enrol_requests (
    code          TEXT PRIMARY KEY,
    identity_key  BYTEA NOT NULL UNIQUE,
    wg_key        BYTEA NOT NULL,
    disco_key     BYTEA NOT NULL,
    name          TEXT NOT NULL,
    os            TEXT NOT NULL,
    from_addr     TEXT NOT NULL,
    created_at    BIGINT NOT NULL,
    expires_at    BIGINT NOT NULL,
    -- set when a user claims the device
    device_id     UUID REFERENCES devices(id) ON DELETE CASCADE,
    claimed_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    denied        BOOLEAN NOT NULL DEFAULT FALSE
);
