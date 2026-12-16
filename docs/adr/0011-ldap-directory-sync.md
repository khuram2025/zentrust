# ADR 0011: LDAP and Active Directory sync

Date: 16 December 2026. Status: accepted.

## Context

Many on-premises customers keep people and groups in Active Directory or
OpenLDAP and have no cloud identity provider that speaks SCIM (ADR for SCIM:
`src/scim.rs`, docs/operations/directory-sync.md). The plan lists directory
sync for the first release. Access rules refer to groups, so group
membership in ZenTrust must follow the directory, and leavers must lose
access without anyone remembering to remove them.

## Decision

1. **One way, read only.** The controller binds with a service account and
   searches; it never writes to the directory. The account needs read access
   to the user and group subtrees only. Admin roles are never taken from the
   directory: an owner grants them in the console.
2. **Encrypted transport only.** `ldaps://` (TLS from the first byte) or
   `ldap://` with StartTLS, which is then required: if the server does not
   agree to StartTLS the sync fails, it never falls back to plaintext. The
   server certificate is checked against the system roots or a CA the
   administrator pastes, with the host name verified. Simple bind only (no
   anonymous bind); the bind password is stored with the settings and never
   returned by the API, like the OIDC client secret.
3. **What is read.** Users under a base DN that match a filter, with a
   username attribute (`sAMAccountName` or `userPrincipalName` for Active
   Directory, `uid` for OpenLDAP), a display name and a stable id
   (`objectGUID` or `entryUUID`, so renames in the directory follow the same
   ZenTrust user). Groups under a base DN that match a filter, with members
   from their `member` attribute (DNs). Presets fill these in for Active
   Directory and OpenLDAP. Results are read with paged searches.
   Active Directory's "account disabled" flag (`userAccountControl` bit 2)
   disables the ZenTrust user. Nested groups are not expanded in this
   version: a user must be a direct member.
4. **Groups.** A directory group becomes a ZenTrust group whose rule name is
   made from its `cn` as SCIM does (`Finance Team` becomes
   `group:finance-team`) and stays when the group is renamed; the directory
   name is shown beside it. Only groups matched by the group filter are
   synced, so an administrator can limit sync to the groups rules use.
5. **One owner per user and group.** Each user and group is local, SCIM or
   LDAP. LDAP sync changes only what it created; SCIM does not see or change
   LDAP users and groups, and LDAP does not change SCIM ones. A directory
   user whose username already belongs to a local or SCIM user is skipped
   and listed in the sync report, so a directory entry cannot take over an
   existing account (for example the first owner's). An administrator can
   still add LDAP users to local groups, give them admin roles, and
   quarantine their devices; membership of LDAP groups comes only from the
   directory. Sign-in with SSO no longer rewrites membership of groups that
   SCIM or LDAP manage.
6. **Signing in.** Users the sync creates have no password. They sign in
   with single sign-on; set the SSO username claim to the same value as the
   LDAP username attribute. On first SSO sign-in the account is linked to
   the provider's subject as for any user. (Signing in with the directory
   password over an LDAP bind is not part of this version.)
7. **Leavers.** A user who is no longer returned by the search (deleted,
   moved out of the base DN, or no longer matching the filter) or who is
   disabled in Active Directory is disabled in ZenTrust: their devices leave
   the mesh within seconds and their console sessions end. They are not
   deleted, so the audit trail keeps their name and an administrator can
   delete them when ready. If they come back, the sync enables them again,
   but only if it was the sync that disabled them: an administrator's own
   disable stands.
8. **Guard against mistakes.** A run that finds no users, or would disable
   more than 20% of LDAP users (and more than 10), stops before changing
   anything and reports why; a wrong base DN or filter must not lock
   everyone out. An administrator can apply such a run once from the
   console after checking its preview. A failed bind, TLS error or search
   error changes nothing.
9. **When.** Every 5 to 1440 minutes (default 15), and on demand from the
   console, which can also show a preview (what would change) without
   applying it. Every change is audited under the actor `ldap sync`. The
   last run's time, result and counts are shown in the console and as
   Prometheus metrics.

## Consequences

- New columns (migration 0012): `users.ldap_id`, `users.ldap_disabled`,
  `groups.ldap_id`. Additive; older controllers ignore them after a
  rollback with `appliance/rollback.sh`.
- Dependency: the `ldap3` crate (MIT or Apache-2.0) with rustls; TLS uses
  the same rustls provider as the rest of the controller.
- Nested Active Directory groups, LDAP bind sign-in and writing back to the
  directory are possible later additions.
