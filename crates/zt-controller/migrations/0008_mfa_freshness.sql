-- "MFA within the last N minutes" per rule. users.mfa_at is when the user
-- last completed MFA (console sign-in with TOTP or a passkey, SSO with MFA
-- at the provider, a fresh TOTP code, or enrolment with password and
-- TOTP). A rule with mfa_max_age_minutes set grants nothing to a user's
-- devices once that long has passed, until the user verifies again.
ALTER TABLE users ADD COLUMN mfa_at BIGINT;
ALTER TABLE rules ADD COLUMN mfa_max_age_minutes INTEGER
    CHECK (mfa_max_age_minutes IS NULL OR mfa_max_age_minutes BETWEEN 5 AND 43200);
