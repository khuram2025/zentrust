# Directory sync (SCIM 2.0)

The controller serves SCIM 2.0 (RFC 7643, RFC 7644) at `/scim/v2` on the
admin listener, so the customer's directory creates, updates, disables and
removes ZenTrust users and groups. A leaver loses access as soon as the
directory sends the change: disabling a user takes their devices out of the
mesh within seconds and ends their console sessions.

## What it does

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

## Credentials

SCIM accepts only an API token (`Authorization: Bearer ztk_...`), never a
console session. In the console an owner opens **API tokens** and creates a
token with the `network_admin` role (it needs the users and groups
permissions) and an expiry that fits your rotation policy (at most a year).
The token is shown once. Every change made with it is audited under the
token's name (`scim.user.create`, `scim.group.update`, ...).

## Microsoft Entra ID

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

## Okta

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

## Checking it

```sh
curl -s -H "Authorization: Bearer $TOKEN" https://<console host>/scim/v2/Users?count=5
```

The audit page lists every directory change, and the Users page shows which
users and groups the directory manages.
