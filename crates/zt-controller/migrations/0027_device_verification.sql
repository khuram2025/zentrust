-- A console login is not by itself a grant to every workstation.
ALTER TABLE sessions ADD COLUMN factor_at BIGINT;
ALTER TABLE sessions ADD COLUMN factor_method TEXT;
CREATE TABLE device_verifications (
 device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 verified_at BIGINT NOT NULL,
 expires_at BIGINT NOT NULL,
 method TEXT NOT NULL,
 scope TEXT[] NOT NULL,
 revoked_at BIGINT
);
CREATE TABLE device_pairings (
 device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 code UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
 expires_at BIGINT NOT NULL
);
CREATE TABLE authenticator_recovery (
 user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 digest BYTEA PRIMARY KEY,
 created_at BIGINT NOT NULL
);
-- Changing credentials invalidates both the verification and its recovery material.
CREATE FUNCTION zt_end_verifications() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.disabled OR OLD.totp_secret IS DISTINCT FROM NEW.totp_secret OR OLD.password_hash IS DISTINCT FROM NEW.password_hash THEN
  DELETE FROM device_verifications WHERE user_id=NEW.id;
  DELETE FROM authenticator_recovery WHERE user_id=NEW.id;
  DELETE FROM device_pairings WHERE device_id IN (SELECT id FROM devices WHERE user_id=NEW.id);
  UPDATE sessions SET factor_at=NULL, factor_method=NULL WHERE user_id=NEW.id;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER end_verifications AFTER UPDATE OF disabled,totp_secret,password_hash ON users FOR EACH ROW EXECUTE FUNCTION zt_end_verifications();

-- A risk provider reports a fresh event through the existing audited signals API.
-- A later low-risk report never resurrects the invalidated session.
CREATE FUNCTION zt_adaptive_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
 target UUID;
BEGIN
 IF TG_TABLE_NAME = 'device_signals' THEN
   IF NEW.attribute <> 'identity.risk' OR NOT NEW.value THEN RETURN NEW; END IF;
   target := NEW.device_id;
 ELSE
   IF NOT NEW.quarantined OR OLD.quarantined THEN RETURN NEW; END IF;
   target := NEW.id;
 END IF;
 IF EXISTS (SELECT 1 FROM settings WHERE key='device_mfa' AND value->>'mode'='adaptive') THEN
   DELETE FROM device_pairings WHERE device_id=target;
   UPDATE device_verifications SET revoked_at=floor(extract(epoch FROM clock_timestamp()))::bigint
     WHERE device_id=target;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER zt_adaptive_signal AFTER INSERT OR UPDATE ON device_signals FOR EACH ROW EXECUTE FUNCTION zt_adaptive_event();
CREATE TRIGGER zt_adaptive_quarantine AFTER UPDATE OF quarantined ON devices FOR EACH ROW EXECUTE FUNCTION zt_adaptive_event();
