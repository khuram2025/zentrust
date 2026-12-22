# Directory sync (SCIM 2.0, LDAP and Active Directory)

Two ways to take users and groups from a directory:

- **SCIM 2.0**, pushed by a cloud identity provider (Entra ID, Okta and
  others): changes arrive within seconds. Below.
- **LDAP or Active Directory**, read by the controller on a schedule: for
  directories on site with no SCIM-capable identity provider. See
  [LDAP and Active Directory](#ldap-and-active-directory) and ADR 0011.

Each user and group belongs to one source (local, SCIM or LDAP); neither
sync changes what the other or an administrator created.

## SCIM

The controller serves SCIM 2.0 (RFC 7643, RFC 7644) at `/scim/v2` on the
admin listener, so the customer's directory creates, updates, disables and
removes ZenTrust users and groups. A leaver loses access as soon as the
directory sends the change: disabling a user takes their devices out of the
mesh within seconds and ends their console sessions.

### What it does

- **Users.** `userName` becomes the ZenTrust username, `displayName` (or
  `name.formatted`, or given and family name) the display name, `active`
  false disables the user. Users created this way have no password: they
  sign in with single sign-on, so set the SSO username claim to the same
  value the directory sends as `userName` (for Entra ID usually the user
  principal name, for Okta the login). Deleting a user deletes their
  devices too.
- **Groups.** A directory group becomes a ZenTrust group. Rules refer to it
  as `group:NAME`, where NAME is the directory's display name in lower case
  with spaces and other characters except `.`, `_` and `-` turned into dashes (`Finance Team`
  becomes `group:finance-team`). When the directory renames the group the
  rule name stays, so rules keep working; the directory's name is shown
  beside it in the console. Membership changes apply to the network within
  seconds.
- **Never over SCIM.** Admin roles are not set by the directory; an owner
  grants them in the console. The last enabled owner can be neither
  disabled nor deleted, and the token's own owner cannot be deleted.
- Users and groups the directory manages carry a "directory" badge on the
  Users page.
- Supported: Users and Groups (list with paging and an `eq` filter on
  `id`, `externalId`, and `userName` for users or `displayName` for
  groups; get, create, replace, patch, delete), `ServiceProviderConfig`, `ResourceTypes` and `Schemas`.
  Not supported: bulk, sort, ETags, password changes.

Directory changes to users and group membership are not held for
two-person approval: the directory is the source of truth for who is in a
group, and rules (which decide what a group may reach) still are.

### Credentials

SCIM accepts only an API token (`Authorization: Bearer ztk_...`), never a
console session. In the console an owner opens **API tokens** and creates a
token with the `network_admin` role (it needs the users and groups
permissions) and an expiry that fits your rotation policy (at most a year).
The token is shown once. Every change made with it is audited under the
token's name (`scim.user.create`, `scim.group.update`, ...).

### Microsoft Entra ID

1. Enterprise applications, New application, Create your own application,
   "Integrate any other application you don't find in the gallery".
2. Provisioning, mode Automatic. Tenant URL `https://<console host>/scim/v2`,
   Secret token the `ztk_` token. Test Connection, Save.
3. Mappings: keep `userPrincipalName` to `userName`, `displayName`,
   `Switch([IsSoftDeleted], , "False", "True", "True", "False")` to
   `active`, `objectId` to `externalId`; for groups `displayName` and
   `members`.
4. Assign users and groups to the application and start provisioning.

Entra's provisioning service runs in Microsoft's cloud. If the console is
not reachable from the internet, which is the usual case for the
appliance, use Microsoft's on-premises provisioning agent, which carries
SCIM calls from Entra to an on-premises SCIM endpoint; see
[On-premises application provisioning to SCIM-enabled apps](https://learn.microsoft.com/en-gb/entra/identity/app-provisioning/on-premises-scim-provisioning).

### Okta

1. Create an app integration (SAML or OIDC, for sign-in) and on its
   General tab enable SCIM provisioning.
2. Provisioning, Integration: SCIM connector base URL
   `https://<console host>/scim/v2`, unique identifier field `userName`,
   push new users, profile updates and groups, authentication mode HTTP
   Header with the `ztk_` token. Test the connector and save.
3. Provisioning, To App: enable Create Users, Update User Attributes and
   Deactivate Users.
4. Assign people, and push groups on the Push Groups tab.

Okta's cloud must reach the console the same way. For an appliance that is
not reachable from the internet Okta offers an
[on-premises provisioning agent](https://help.okta.com/en-us/Content/Topics/Provisioning/opp/opp-architecture.htm);
check which SCIM version your agent sends, because ZenTrust implements SCIM
2.0 only.

### Checking it

```sh
curl -s -H "Authorization: Bearer $TOKEN" https://<console host>/scim/v2/Users?count=5
```

The audit page lists every directory change, and the Users page shows which
users and groups the directory manages.

## LDAP and Active Directory

The controller binds with a read-only service account and reads users and
groups every 5 to 1440 minutes (default 15). It never writes to the
directory and never sets admin roles.

### Set it up

1. Create a service account that can read the user and group subtrees and
   nothing else.
2. In the console open **System → Sign-in**, tick **Take users and groups from LDAP
   or Active Directory** and pick the **Active Directory** or **OpenLDAP**
   preset.
3. Server URL: `ldaps://dc1.corp.example.com` (port 636), or
   `ldap://dc1.corp.example.com` with **Use StartTLS**. Plaintext LDAP is
   refused, and the server certificate is checked (paste the CA if it is a
   private one, such as an Active Directory Certificate Services root).
4. Bind DN and password of the service account; base DNs and filters for
   users and groups. Limit the group filter to the groups your rules use,
   for example
   `(&(objectClass=group)(cn=ZT-*))`.
5. Save, then **Preview** under the form: it shows what a sync would
   create, update, disable and skip without changing anything. Then **Sync
   now**, and turn on **Sync on a schedule**.

Users the sync creates have no password: they sign in with single sign-on.
Set the SSO username claim to the same value as the LDAP username attribute
(for Active Directory, `sAMAccountName` or `userPrincipalName`).

### What it does

- Directory users matching the filter become ZenTrust users, followed by
  their stable id (`objectGUID` or `entryUUID`), so renames carry over.
- Groups matching the filter become ZenTrust groups named for rules from
  their `cn` (`Finance Team` becomes `group:finance-team`); the name stays
  when the group is renamed. Members are the group's direct `member`
  entries (nested groups are not expanded). Large Active Directory groups
  are read in ranges.
- A user who disappears from the search, or is disabled in Active
  Directory, is disabled in ZenTrust: devices leave the mesh within
  seconds, console sessions end. They are not deleted. If they return, the
  sync enables them again, unless an administrator disabled them.
- A directory user whose name already belongs to a local or SCIM user is
  skipped and listed in the report; the existing account is not taken over.
- Administrators can add synced users to local groups and give them admin
  roles; membership of synced groups comes only from the directory.
- A run that finds no users, or would disable more than 20% (and more than
  10) of synced users, stops without changing anything. Check the preview;
  **Apply anyway** applies it once.
- Every change is in the audit trail under `ldap sync`. Prometheus has
  `zentrust_ldap_last_sync_timestamp_seconds`; alert when it is older than
  a few intervals.
