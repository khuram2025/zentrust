# Single sign-on to the console

The console accepts three ways in besides a password and authenticator code:
passkeys, OpenID Connect and SAML 2.0. OIDC and SAML can be on at the same
time; each gets its own button on the sign-in page. Both link a person to a
ZenTrust user the same way (see "How people are matched" below). Design:
ADR 0005 (OIDC and passkeys) and ADR 0012 (SAML).

Single sign-on is for the console. Devices enrol with the console session
of the person who signs in, so SSO also covers device enrolment.

## SAML 2.0

### At the identity provider

Register ZenTrust as a SAML application (relying party trust in AD FS,
enterprise application in Entra ID, SAML app in Okta, service provider in
Shibboleth or Keycloak) with:

| Setting | Value |
| --- | --- |
| Entity ID (identifier, audience) | `https://<console>/api/saml/metadata` (the console fills this in; any URI works if it matches) |
| Assertion consumer service (reply URL) | `https://<console>/api/saml/acs`, HTTP-POST binding |
| Metadata | `https://<console>/api/saml/metadata` once SAML is saved in the console |
| NameID | persistent (best) or email address; not transient |
| Signing | sign the assertion, the response or both, with SHA-256 or stronger |
| Encryption | off (the answer goes over HTTPS straight to the controller) |
| Sign-in flow | service-provider initiated; IdP-initiated sign-in is refused |

Then note the provider's entity ID (issuer), its single sign-on URL for the
HTTP-Redirect binding and its token-signing certificate (PEM, or Base64 DER
wrapped in `-----BEGIN CERTIFICATE-----` lines).

Provider notes:

- **AD FS**: the identifier is the entity ID above; the issuer is usually
  `http://<adfs host>/adfs/services/trust` and the SSO URL
  `https://<adfs host>/adfs/ls/`. Add claim rules for NameID (persistent or
  UPN), and optionally UPN or sAMAccountName for the username, display name
  and "Token-Groups - Unqualified Names" for groups.
- **Entra ID**: the issuer is `https://sts.windows.net/<tenant id>/`; the
  groups claim name is
  `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` and sends
  object IDs unless you choose "sAMAccountName" or "Cloud-only group display
  names".
- **Okta**: download the signing certificate from the app's sign-on tab;
  add a group attribute statement if groups should follow.

### In the console

System, Sign-in, "Single sign-on (SAML 2.0)": tick the box, check the console
entity ID and ACS URL (pre-filled from the address you are using), paste
the provider's entity ID, SSO URL and certificate, and optionally the
attribute names for username, display name and groups. During a certificate
rollover paste both certificates; either may sign. Save, then try the
"Sign in with SAML" button in a private window before you rely on it.

The `/api/saml/metadata` document can be imported at the provider instead
of typing the values.

### What is checked

The response must answer a sign-in this browser started in the last ten
minutes, once. It must be signed by a configured certificate (response or
assertion), hold exactly one assertion from the configured issuer, be meant
for this console (audience, recipient, destination) and be within its
validity window (two minutes of clock skew). Keep the controller's clock in
sync (the appliance runs systemd-timesyncd). Failures go back to the sign-in
page with the reason, and are written to the audit log as
`session.sso_refused` with target `saml`.

## How people are matched

The first time someone signs in, the username (the OIDC username claim, or
the SAML username attribute or NameID) must match a ZenTrust user, or the
user is created when "Create a ZenTrust user the first time someone signs
in" is on. From then on the user is linked to the provider's stable
identifier (OIDC `sub`, SAML NameID), so a later username change at the
provider does not move the account, and someone else who takes the old
username cannot become this user. An administrator can clear the link
(together with the user's authenticator) with
`POST /api/users/{id}/reset-mfa`.

Admin roles are never taken from the provider. If a groups claim or
attribute is set, membership of ZenTrust groups with the same names follows
it at each sign-in, except groups that SCIM or LDAP manage.

When the provider enforces MFA, tick "The provider already enforces MFA";
otherwise users with a ZenTrust authenticator code still enter it. SAML
also counts as MFA when the assertion's authentication context is a known
multi-factor class (REFEDS MFA, Microsoft `multipleauthn`).
