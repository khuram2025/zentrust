-- The identity provider account (issuer and subject) each user signs in
-- with by SSO. A username claim can change or be reused at the provider;
-- the subject cannot. A user is linked on their first SSO sign-in and only
-- that subject may sign in as them afterwards, until an administrator
-- resets the user's sign-in factors.
ALTER TABLE users ADD COLUMN oidc_issuer TEXT;
ALTER TABLE users ADD COLUMN oidc_subject TEXT;
CREATE UNIQUE INDEX users_oidc_identity ON users (oidc_issuer, oidc_subject)
    WHERE oidc_subject IS NOT NULL;
