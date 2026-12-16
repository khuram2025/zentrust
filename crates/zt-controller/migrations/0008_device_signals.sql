-- Device health the controller judges itself (src/signals.rs).
-- last_addr: the source address of the device's latest control connection,
-- as the controller's socket saw it (for source_network checks).
ALTER TABLE devices ADD COLUMN last_addr TEXT;

-- What outside systems (EDR, MDM) last reported about devices through the
-- API, one row per device and attribute (for external checks).
CREATE TABLE device_signals (
    device_id  UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    attribute  TEXT NOT NULL,
    value      BOOLEAN NOT NULL,
    source     TEXT NOT NULL,
    at         BIGINT NOT NULL,
    PRIMARY KEY (device_id, attribute)
);
