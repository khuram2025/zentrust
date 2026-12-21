-- 0018, 0019 and 0021 are reserved for parallel work.
-- Administrator settings for one subnet route of one gateway device, keyed
-- like devices.approved_routes. A missing row keeps the earlier behavior:
-- default priority, and global scope for a route a device advertises.
-- Appliance routes keep their scope in the appliance_routes setting.
CREATE TABLE route_settings (
    gateway_id uuid NOT NULL REFERENCES devices ON DELETE CASCADE,
    prefix text NOT NULL,
    -- Lower is preferred. NULL means the default priority.
    priority integer CHECK (priority BETWEEN 0 AND 1000),
    -- Limits a device-advertised route to approved members of one network.
    -- No foreign key: a deleted network leaves the route visible to nobody.
    network_id text CHECK (network_id ~ '^[0-9a-f]{16}$'),
    -- An administrator declined the advertised route. Approving it clears this.
    rejected_at bigint,
    updated_at bigint NOT NULL,
    PRIMARY KEY (gateway_id, prefix)
);
