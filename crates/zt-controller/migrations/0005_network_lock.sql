-- Network lock: the chain of signed lock states, and each device's
-- signature from a lock key. The controller cannot create either.
CREATE TABLE lock_updates (
    version    BIGINT PRIMARY KEY,
    body       JSONB NOT NULL,
    created_at BIGINT NOT NULL
);
ALTER TABLE devices ADD COLUMN lock_sig JSONB;
