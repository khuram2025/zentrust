-- ZenTrust controller schema, version 13: custom administrator roles
-- (ADR 0013). Users and API tokens keep carrying their role by name in
-- users.admin_role and api_tokens.role; names here never clash with the
-- built-in roles (owner, network_admin, policy_admin, helpdesk, auditor).

CREATE TABLE admin_roles (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    -- any of devices, setup_keys, users, groups, rules (never admins)
    permissions TEXT[] NOT NULL,
    created_at  BIGINT NOT NULL
);
