ALTER TABLE posture_checks
    ADD COLUMN network_id text REFERENCES mesh_networks(id) ON DELETE RESTRICT,
    ADD CONSTRAINT single_scope CHECK (device_id IS NULL OR network_id IS NULL);

-- Cache of effective permissions for transition logging across restarts.
CREATE TABLE security_state (
    device_id uuid PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    decision jsonb NOT NULL
);
