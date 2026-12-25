ALTER TABLE device_inventory ADD COLUMN profile jsonb NOT NULL DEFAULT '{}'::jsonb;
-- Retain a deleted target's UUID so its checks can never become global.
ALTER TABLE posture_checks ADD COLUMN device_id uuid;
