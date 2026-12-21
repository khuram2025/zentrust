-- Firewall rules per network, deny rules, health conditions, flow log and
-- hit counters (src/firewall.rs, src/firewall_api.rs).
--
-- Additive only. Every existing rule stays in the global section
-- (network_id NULL) with log off and no health condition, and every
-- existing network keeps "members can reach each other" off, so who can
-- reach whom does not change. This migration does not depend on 0020 and
-- runs before or after it.

-- deny joins allow and isolate
ALTER TABLE rules DROP CONSTRAINT IF EXISTS rules_action_check;
ALTER TABLE rules ADD CONSTRAINT rules_action_check
    CHECK (action IN ('allow', 'isolate', 'deny'));

ALTER TABLE rules
    -- The network whose rule set holds the rule. NULL: the global section.
    -- Deleting a network deletes its rule set.
    ADD COLUMN network_id text REFERENCES mesh_networks(id) ON DELETE CASCADE,
    -- Connections the rule decides go to the flow log.
    ADD COLUMN log boolean NOT NULL DEFAULT false,
    -- The least health a source needs in the rule's network.
    ADD COLUMN min_health text CHECK (min_health IN ('healthy', 'at_risk')),
    ADD CONSTRAINT rules_health_needs_network
        CHECK (min_health IS NULL OR network_id IS NOT NULL);
CREATE INDEX rules_network ON rules(network_id);

-- A network's default: members may reach each other on every port, as in
-- ZeroTier. Off keeps ZenTrust's default deny. The API shows it with the
-- network's rule set; it is not a stored rule.
ALTER TABLE mesh_networks
    ADD COLUMN members_reach boolean NOT NULL DEFAULT false;

-- Connections clients report, as the controller attributes them to rules.
-- Rows are kept for the configured number of days and up to a total cap;
-- see firewall.rs for the rate limits that protect the cap.
CREATE TABLE flow_log (
    id          bigserial PRIMARY KEY,
    -- last time the client saw the connection (Unix seconds)
    at          bigint NOT NULL,
    first_at    bigint NOT NULL,
    -- the device whose client reported it
    reporter    uuid NOT NULL,
    src_device  uuid,
    dst_device  uuid,
    src_ip      text NOT NULL,
    dst_ip      text NOT NULL,
    -- the network of the deciding rule, if it is a network rule
    network_id  text,
    proto       text NOT NULL,
    port        integer,
    action      text NOT NULL CHECK (action IN ('allow', 'deny')),
    rule_id     uuid,
    -- what decided: rule, network_default, default_deny, quarantine,
    -- condition, isolate or unattributed
    decided_by  text NOT NULL,
    count       integer NOT NULL CHECK (count > 0)
);
CREATE INDEX flow_log_at ON flow_log(at);
CREATE INDEX flow_log_src ON flow_log(src_device, at DESC);
CREATE INDEX flow_log_dst ON flow_log(dst_device, at DESC);
CREATE INDEX flow_log_network ON flow_log(network_id, at DESC);

-- How often each rule decided a reported connection, and when it last did.
-- rule_id is a rule's id or a network default's id (firewall.rs); no
-- foreign key, stale entries are pruned.
CREATE TABLE rule_hits (
    rule_id  uuid PRIMARY KEY,
    hits     bigint NOT NULL DEFAULT 0,
    last_at  bigint NOT NULL
);
