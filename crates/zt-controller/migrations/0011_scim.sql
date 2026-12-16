-- Directory sync over SCIM 2.0 (src/scim.rs). Groups get a stable id, since
-- SCIM renames groups while rules keep referring to group:NAME; a SCIM
-- display name is kept apart from the name rules use.
ALTER TABLE groups ADD COLUMN id UUID NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE groups ADD CONSTRAINT groups_id_key UNIQUE (id);
ALTER TABLE groups ADD COLUMN display_name TEXT;
ALTER TABLE groups ADD COLUMN external_id TEXT;
ALTER TABLE users ADD COLUMN external_id TEXT;
-- users and groups the directory created or adopted
ALTER TABLE users ADD COLUMN scim BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE groups ADD COLUMN scim BOOLEAN NOT NULL DEFAULT FALSE;
