-- Reusable objects, rule set drafts and versions, and saved access tests
-- (src/objects.rs, src/rule_sets.rs, src/access_tests.rs). Additive only: no
-- rule uses an object yet, and no draft or version exists until a rule set
-- is next changed, so who can reach whom stays as it is.

-- Rules name an object as object:ID in src, dst or ports.
CREATE TABLE policy_objects (
    id          uuid PRIMARY KEY,
    name        text NOT NULL,
    -- devices (selectors), addresses (net:CIDR) or services (ports)
    kind        text NOT NULL CHECK (kind IN ('devices', 'addresses', 'services')),
    members     text[] NOT NULL,
    description text NOT NULL DEFAULT '',
    updated_at  bigint NOT NULL
);
CREATE UNIQUE INDEX policy_objects_name ON policy_objects(lower(name));

-- One draft per rule set; network_id NULL is the global section.
CREATE TABLE rule_set_drafts (
    network_id  text REFERENCES mesh_networks(id) ON DELETE CASCADE,
    -- {members_can_reach, rules: [{id, rule}]}
    content     jsonb NOT NULL,
    -- fingerprint of the rule set the draft was started from
    base        text NOT NULL,
    revision    bigint NOT NULL,
    updated_by  text NOT NULL,
    updated_at  bigint NOT NULL
);
CREATE UNIQUE INDEX rule_set_drafts_scope ON rule_set_drafts((coalesce(network_id, '')));

-- What each rule set looked like after each change, newest kept.
CREATE TABLE rule_set_versions (
    network_id  text REFERENCES mesh_networks(id) ON DELETE CASCADE,
    number      bigint NOT NULL,
    content     jsonb NOT NULL,
    at          bigint NOT NULL,
    changed_by  text NOT NULL,
    -- start (as found), edit, publish or restore
    source      text NOT NULL,
    note        text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX rule_set_versions_number
    ON rule_set_versions((coalesce(network_id, '')), number);

CREATE TABLE access_tests (
    id          uuid PRIMARY KEY,
    name        text NOT NULL,
    src         text NOT NULL,
    dst         text NOT NULL,
    proto       text NOT NULL CHECK (proto IN ('tcp', 'udp', 'icmp')),
    port        integer CHECK (port BETWEEN 1 AND 65535),
    expect      text NOT NULL CHECK (expect IN ('allowed', 'blocked')),
    created_at  bigint NOT NULL
);
