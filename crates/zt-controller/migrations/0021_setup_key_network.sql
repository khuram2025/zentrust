-- A setup key may name the network its devices join, as approved members, when
-- they enroll. NULL keeps the earlier behavior: the device joins no network.
-- Deleting a network revokes its keys (networks.rs), so a key never outlives
-- the network it was made for.
ALTER TABLE setup_keys
    ADD COLUMN network_id text REFERENCES mesh_networks(id) ON DELETE SET NULL;
