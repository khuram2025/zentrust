# ADR 0013: Custom administrator roles

Date: 16 December 2026. Status: accepted.

## Context

The console and API have five built-in roles (owner, network admin, policy
admin, helpdesk, auditor). The plan's RBAC row also lists custom roles:
customers want roles such as "first-line support may manage devices and
setup keys" or "the security team may change rules and groups but not
users" without making those people owners.

## Decision

1. **A custom role is a name plus permissions** out of the ones the API
   already checks: `devices`, `setup_keys`, `users`, `groups`, `rules`.
   Every role can view. `admins` (other administrators, settings, updates,
   the network lock, API tokens, custom roles themselves) is never part of a
   custom role, so a custom role cannot grant itself or anyone else more.
   No new permission kinds or per-object scopes in this step.
2. **Owners define them** (`/api/roles`, permission `admins`); everyone with
   a role can list them. Names are lowercase (`[a-z][a-z0-9_-]{0,31}`) and
   never a built-in role's name. Built-in roles cannot be changed.
3. **Holders carry the role by name** in the existing `users.admin_role`
   and `api_tokens.role` columns. The name is resolved on every request
   (`roles::resolve`), so changing a role's permissions applies at once, and
   a name that no longer resolves means no permissions (fail closed). A
   role that users or live API tokens have cannot be deleted.
4. **Two-person approval** counts holders of custom roles with `rules` as
   approvers, like policy admins, and a change still needs its requester to
   hold the permission when it is approved.
5. `/api/me` now lists the caller's permissions; the console decides what
   to show from that list instead of a table of role names.
6. Everything is audited: `role.create`, `role.update` (with the permissions
   before and after), `role.delete`.

## Consequences

- Migration 0013 adds the `admin_roles` table (additive).
- API tokens may carry custom roles; the token creation rules are unchanged
  (console session, owner, expiry).
- Scoped roles (for example devices of one group only) remain possible
  later as an extra column, without changing how roles are carried.
