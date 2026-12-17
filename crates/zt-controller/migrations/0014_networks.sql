-- 0013 reserved for the independent roles work.
CREATE TABLE mesh_networks (
    id text PRIMARY KEY CHECK (id ~ '^[0-9a-f]{16}$'),
    name text UNIQUE NOT NULL,
    description text NOT NULL DEFAULT '',
    created_at bigint NOT NULL
);
CREATE TABLE mesh_members (
    network_id text REFERENCES mesh_networks ON DELETE CASCADE,
    device_id uuid REFERENCES devices ON DELETE CASCADE,
    approved boolean NOT NULL DEFAULT false,
    requested_at bigint NOT NULL,
    PRIMARY KEY(network_id,device_id)
);
CREATE INDEX mesh_members_device ON mesh_members(device_id);
CREATE TABLE device_inventory (
    device_id uuid PRIMARY KEY REFERENCES devices ON DELETE CASCADE,
    collected_at bigint NOT NULL,
    os text NOT NULL,
    software jsonb NOT NULL
);
