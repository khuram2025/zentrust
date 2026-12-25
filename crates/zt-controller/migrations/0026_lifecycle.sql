-- Access that ends, temporary devices, notifications and the overview's
-- history (src/lifecycle.rs, src/notices.rs, src/overview_history.rs).
--
-- Additive only. Devices already enrolled keep their access without an end:
-- `access_until` stays NULL until someone renews the device or gives every
-- user device an end in the settings.
ALTER TABLE devices
    -- After this (Unix seconds) the device reaches nothing until it is
    -- renewed. NULL: no end.
    ADD COLUMN access_until bigint,
    -- An administrator decided that the device's access does not end.
    ADD COLUMN access_unlimited boolean NOT NULL DEFAULT false,
    -- Removed after it has been offline for a while.
    ADD COLUMN temporary boolean NOT NULL DEFAULT false;
ALTER TABLE setup_keys
    -- Devices that enroll with the key are temporary.
    ADD COLUMN temporary boolean NOT NULL DEFAULT false;

-- What administrators are told about. One open row per `key`; it is settled
-- some time after the matter ended.
CREATE TABLE notices (
    id bigserial PRIMARY KEY,
    key text NOT NULL,
    kind text NOT NULL,
    title text NOT NULL,
    link text NOT NULL,
    at bigint NOT NULL,
    ended_at bigint,
    settled boolean NOT NULL DEFAULT false,
    -- when each channel took it; NULL while it has not
    webhook_at bigint,
    email_at bigint
);
CREATE UNIQUE INDEX notices_open ON notices(key) WHERE NOT settled;
CREATE INDEX notices_at ON notices(at);

-- Per hour: sums over `samples` samples of how devices were, and totals of
-- what they sent and what connections were allowed and refused.
CREATE TABLE overview_history (
    hour bigint PRIMARY KEY,
    samples integer NOT NULL DEFAULT 0,
    online bigint NOT NULL DEFAULT 0,
    attention bigint NOT NULL DEFAULT 0,
    bytes bigint NOT NULL DEFAULT 0,
    allowed bigint NOT NULL DEFAULT 0,
    denied bigint NOT NULL DEFAULT 0
);
