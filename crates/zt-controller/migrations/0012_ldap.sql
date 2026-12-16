-- LDAP and Active Directory sync (src/ldap.rs, ADR 0011). A user or group
-- with an ldap_id belongs to the sync: its stable id in the directory
-- (objectGUID or entryUUID), so renames there follow the same row.
ALTER TABLE users ADD COLUMN ldap_id TEXT;
ALTER TABLE users ADD CONSTRAINT users_ldap_id_key UNIQUE (ldap_id);
-- set when the sync disabled the user (gone from the directory or disabled
-- there), so it enables only users it disabled itself
ALTER TABLE users ADD COLUMN ldap_disabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE groups ADD COLUMN ldap_id TEXT;
ALTER TABLE groups ADD CONSTRAINT groups_ldap_id_key UNIQUE (ldap_id);
