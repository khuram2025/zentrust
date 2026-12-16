-- Two-person approval (src/changes.rs): with the setting on, changes to
-- rules and posture checks wait here until a second administrator approves.
-- before: how the rule or check looked when the change was asked for, so a
-- change approves only against what the approver saw.
CREATE TABLE change_requests (
    id             UUID PRIMARY KEY,
    change         JSONB NOT NULL,
    before         JSONB,
    requested_by   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_via  TEXT,
    created_at     BIGINT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('pending', 'approved', 'rejected', 'cancelled', 'failed')),
    decided_by     UUID REFERENCES users(id) ON DELETE SET NULL,
    decided_at     BIGINT,
    note           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX change_requests_pending ON change_requests (created_at) WHERE state = 'pending';
