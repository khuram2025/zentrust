-- Conditions an allow rule puts on its source and destination devices
-- (zt_policy::When as JSON): health, posture checks, system, client version
-- and last check-in, in "all of" and "any of" groups. NULL: no condition, as
-- before. min_health and require_posture stay and still apply.
ALTER TABLE rules
    ADD COLUMN src_when jsonb,
    ADD COLUMN dst_when jsonb,
    ADD CONSTRAINT rules_conditions_need_allow
        CHECK (action = 'allow' OR (src_when IS NULL AND dst_when IS NULL));
