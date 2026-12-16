# ADR 0012: SAML 2.0 sign-in with a narrow, in-house signature check

Date: 16 December 2026. Status: accepted.

## Context

OpenID Connect sign-in exists (ADR 0005). Many on-premises customers run
AD FS, Shibboleth or older Okta and Entra ID integrations that speak only
SAML 2.0, and the plan lists SAML for the first release.

SAML's security rests on XML Signature, which is where most SAML
vulnerabilities live: signature wrapping (the checked element is not the
one that is read), comments that split text differently for the verifier
and the reader, DTDs and entity expansion, and canonicalization mistakes.
The Rust options were:

- `samael` verifies signatures only through `xmlsec`/libxml2 and OpenSSL,
  which ZenTrust avoids (one crypto library, `ring`; no system OpenSSL).
- Pure-Rust XML security crates exist but are young (0.1 releases) and
  general (many algorithms, transforms and key sources), which is more
  surface than we need.

What we need is narrow: verify one enveloped signature on a response or an
assertion, with the algorithms every mainstream provider uses.

## Decision

1. **Own reader and canonicalization** (`src/xmldsig.rs`), on the
   `xmlparser` tokenizer: DTDs, entity declarations, processing
   instructions and comments are refused outright; only the five predefined
   entities and character references are expanded; depth, size (256 KiB)
   and attribute counts are capped. Exclusive XML canonicalization (without
   comments, with InclusiveNamespaces) is implemented over that tree.
2. **One signature shape.** `ds:Signature` is a direct child of the signed
   element; exactly one `Reference`, whose URI is `#` + that element's
   `ID`, which must be unique in the document; transforms exactly
   enveloped-signature then exclusive c14n; digests SHA-256/384/512;
   signatures RSA PKCS#1 v1.5 with SHA-256/384/512 or ECDSA P-256/P-384.
   SHA-1 is refused. Keys come only from the configured certificates
   (several allowed for rollover); `KeyInfo` in the message is ignored and
   certificate dates are not checked (the certificate is pinned, as in
   most SAML deployments).
3. **No wrapping room.** The response must hold exactly one assertion, as
   its direct child, and no assertion anywhere else. Signatures may sit only
   on the response or the assertion, and each one present must verify; at
   least one must be present. Values are read only from that response and
   assertion. Encrypted assertions are refused (the answer travels over
   HTTPS straight to the controller).
4. **Service-provider initiated only.** `/api/saml/login` sends an unsigned
   AuthnRequest (HTTP-Redirect binding) and remembers its ID, keyed by a
   hash of a random state that is both the RelayState and an HttpOnly,
   Secure, SameSite=None cookie scoped to `/api/saml`. The ACS
   (`/api/saml/acs`, HTTP-POST binding) requires the cookie to match the
   RelayState and takes the request out of the pending set, so each
   request is answered once, within ten minutes, in the browser that
   started it. Unsolicited (IdP-initiated) responses are refused. Pending
   requests are kept in memory: a controller restart cancels sign-ins under
   way.
5. **Assertion checks.** Issuer equals the configured entity ID (response
   and assertion); `InResponseTo` matches; `Destination`, when present, and
   the bearer `SubjectConfirmationData` `Recipient` equal the ACS URL;
   `NotOnOrAfter`, `NotBefore`, `SessionNotOnOrAfter` and `IssueInstant`
   (at most ten minutes old) with two minutes of clock skew; every
   `AudienceRestriction` names our entity ID, and at least one exists.
   Transient NameIDs are refused because they cannot link an account.
6. **Same accounts as OIDC.** The person is linked by (IdP entity ID,
   NameID) in the existing `oidc_issuer`/`oidc_subject` columns; matching
   by username the first time, auto-create, group sync into local groups
   (never SCIM or LDAP groups) and the MFA rule are shared with OIDC
   (`oidc::sign_in`). MFA counts when the owner trusts the provider or the
   authentication context class is a known multi-factor one (REFEDS MFA,
   Microsoft `multipleauthn`, SAML mobile two-factor and time-sync token).
7. **The ACS sits outside the console's cross-site guard**, because the
   identity provider's page posts to it from another site. Every other
   state-changing endpoint still needs `X-ZenTrust`.

## Consequences

- No new migration; `Settings.saml` is a new optional JSON field, ignored
  by older controllers.
- New dependencies: `xmlparser`, `x509-parser` (already present through
  `ldap3`) and `flate2` (pure-Rust backend), all MIT or Apache-2.0.
- Providers configured for SHA-1, encrypted assertions, transient NameIDs
  or IdP-initiated sign-in must be changed; the console says so.
- Tests verify real output of two independent signers (pysaml2 and
  xmlsec1 fixtures, RSA and ECDSA, different namespace layouts) and an end
  to end sign-in signed by `xmlsec1` at test time (CI installs it). A fuzz
  target (`saml_response`) covers the reader, canonicalization and whole
  responses. An external review of this code is part of the pre-release
  security review.
