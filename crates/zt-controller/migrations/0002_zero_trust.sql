-- ZenTrust controller schema, version 2: zero trust controls.

ALTER TABLE rules
    -- allow, or isolate (block everything between src and dst)
    ADD COLUMN action              TEXT NOT NULL DEFAULT 'allow' CHECK (action IN ('allow', 'isolate')),
    -- weekly windows, see schedule.rs; NULL = always
    ADD COLUMN schedule            JSONB,
    ADD COLUMN valid_from          BIGINT,
    ADD COLUMN valid_until         BIGINT,
    -- posture checks the source device must pass
    ADD COLUMN require_posture     TEXT[] NOT NULL DEFAULT '{}',
    -- also applies to quarantined devices
    ADD COLUMN remediation         BOOLEAN NOT NULL DEFAULT FALSE,
    -- grants nothing by itself; users request it for a limited time
    ADD COLUMN requestable         BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN max_request_minutes INTEGER NOT NULL DEFAULT 60;

-- Just-in-time access requests against requestable rules.
CREATE TABLE access_requests (
    id          UUID PRIMARY KEY,
    rule_id     UUID NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    reason      TEXT NOT NULL,
    minutes     INTEGER NOT NULL,
    state       TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'denied', 'cancelled')),
    created_at  BIGINT NOT NULL,
    decided_by  UUID REFERENCES users(id) ON DELETE SET NULL,
    decided_at  BIGINT,
    -- set when approved
    expires_at  BIGINT
);
CREATE INDEX access_requests_active ON access_requests (state, expires_at);

-- Posture checks pushed to devices.
CREATE TABLE posture_checks (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    -- linux, windows, macos; empty = all
    platforms   TEXT[] NOT NULL DEFAULT '{}',
    -- zt_wire::control::CheckKind as JSON
    spec        JSONB NOT NULL,
    -- devices that fail a required check are quarantined
    required    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  BIGINT NOT NULL
);

ALTER TABLE devices
    ADD COLUMN quarantined       BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN quarantine_reason TEXT NOT NULL DEFAULT '',
    -- last posture results, [{name, ok, detail}]
    ADD COLUMN posture           JSONB NOT NULL DEFAULT '[]',
    ADD COLUMN posture_at        BIGINT,
    ADD COLUMN client_version    TEXT NOT NULL DEFAULT '',
    -- subnet routes the device offers, and those an administrator approved
    ADD COLUMN advertised_routes TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN approved_routes   TEXT[] NOT NULL DEFAULT '{}';
