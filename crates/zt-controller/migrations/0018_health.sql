-- Health profiles: named sets of posture checks that a network requires of
-- its members, with per-network consequences (src/health.rs).
--
-- Nothing here changes existing posture checks. A check marked required
-- still quarantines a failing device across the whole mesh, exactly as
-- before; only networks an administrator gives a health profile get the
-- new per-network consequences.

CREATE TABLE health_profiles (
    id          uuid PRIMARY KEY,
    name        text UNIQUE NOT NULL,
    description text NOT NULL DEFAULT '',
    created_at  bigint NOT NULL,
    updated_at  bigint NOT NULL
);

-- A check in a profile, critical (failing makes the device unhealthy) or
-- warning (failing makes it at risk), and how long it may fail before it
-- counts.
CREATE TABLE health_profile_checks (
    profile_id uuid NOT NULL REFERENCES health_profiles(id) ON DELETE CASCADE,
    check_name text NOT NULL REFERENCES posture_checks(name) ON DELETE RESTRICT,
    severity   text NOT NULL CHECK (severity IN ('critical', 'warning')),
    grace_secs bigint NOT NULL DEFAULT 0 CHECK (grace_secs BETWEEN 0 AND 2592000),
    PRIMARY KEY (profile_id, check_name)
);
CREATE INDEX health_profile_checks_check ON health_profile_checks(check_name);

-- A network's health requirement. New requirements default to blocking
-- the network for unhealthy members, not quarantining them everywhere.
CREATE TABLE network_health (
    network_id   text PRIMARY KEY REFERENCES mesh_networks(id) ON DELETE CASCADE,
    profile_id   uuid NOT NULL REFERENCES health_profiles(id) ON DELETE RESTRICT,
    on_unhealthy text NOT NULL DEFAULT 'block_network'
        CHECK (on_unhealthy IN ('warn', 'remediation', 'block_network', 'quarantine')),
    on_at_risk   text NOT NULL DEFAULT 'warn'
        CHECK (on_at_risk IN ('warn', 'remediation', 'block_network', 'quarantine')),
    updated_at   bigint NOT NULL
);
CREATE INDEX network_health_profile ON network_health(profile_id);

-- Since when the controller has seen a check fail on a device, for grace
-- periods. Cleared when the check passes again.
CREATE TABLE health_failures (
    device_id  uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    check_name text NOT NULL REFERENCES posture_checks(name) ON DELETE CASCADE,
    since      bigint NOT NULL,
    PRIMARY KEY (device_id, check_name)
);

-- Current status per device and network, to detect transitions across
-- restarts.
CREATE TABLE health_state (
    device_id  uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    network_id text NOT NULL REFERENCES mesh_networks(id) ON DELETE CASCADE,
    profile_id uuid NOT NULL,
    status     text NOT NULL,
    since      bigint NOT NULL,
    PRIMARY KEY (device_id, network_id)
);

-- Status transitions, kept for a bounded time and count (src/health.rs).
CREATE TABLE health_timeline (
    id          bigserial PRIMARY KEY,
    device_id   uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    network_id  text NOT NULL,
    profile_id  uuid NOT NULL,
    at          bigint NOT NULL,
    from_status text,
    to_status   text NOT NULL,
    consequence text NOT NULL,
    checks      jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX health_timeline_device ON health_timeline(device_id, at DESC, id DESC);
CREATE INDEX health_timeline_at ON health_timeline(at);
