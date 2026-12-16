-- Signed client updates that the controller stores and offers to devices.
ALTER TABLE devices ADD COLUMN platform TEXT NOT NULL DEFAULT '';

CREATE TABLE updates (
    sha256      TEXT PRIMARY KEY,
    product     TEXT NOT NULL,
    platform    TEXT NOT NULL,
    version     TEXT NOT NULL,
    kind        TEXT NOT NULL,
    file_name   TEXT NOT NULL,
    size        BIGINT NOT NULL,
    -- the signed manifest exactly as the release tool wrote it
    manifest    JSONB NOT NULL,
    offered     BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  BIGINT NOT NULL
);
CREATE INDEX updates_offered ON updates (product, platform) WHERE offered;
