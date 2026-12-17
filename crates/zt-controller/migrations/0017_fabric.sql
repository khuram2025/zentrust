-- An empty pool keeps the original shared-overlay behavior.
ALTER TABLE mesh_networks ADD COLUMN pool text NOT NULL DEFAULT '';
ALTER TABLE mesh_networks ADD COLUMN auto_join boolean NOT NULL DEFAULT false;
ALTER TABLE mesh_networks ADD COLUMN discoverable boolean NOT NULL DEFAULT false;
ALTER TABLE mesh_members ADD COLUMN address text;
CREATE UNIQUE INDEX mesh_member_address ON mesh_members(address) WHERE address IS NOT NULL;
CREATE TABLE network_invitations (
  digest bytea PRIMARY KEY,
  network_id text NOT NULL REFERENCES mesh_networks ON DELETE CASCADE,
  expires_at bigint NOT NULL
);
CREATE INDEX network_invitations_network ON network_invitations(network_id);

