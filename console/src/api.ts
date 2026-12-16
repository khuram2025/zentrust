// Thin client for the controller's admin API. Every state change carries the
// X-ZenTrust header the server requires against cross-site requests.

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: "same-origin",
    headers: {
      "content-type": "application/json",
      ...(method === "GET" ? {} : { "x-zentrust": "1" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204 || res.status === 201) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText);
  return data as T;
}

export const api = {
  get: <T>(p: string) => call<T>("GET", p),
  post: <T>(p: string, b: unknown = {}) => call<T>("POST", p, b),
  put: <T>(p: string, b: unknown) => call<T>("PUT", p, b),
  patch: <T>(p: string, b: unknown) => call<T>("PATCH", p, b),
  del: <T>(p: string) => call<T>("DELETE", p),
};

/** A built-in role (owner, network_admin, policy_admin, helpdesk, auditor) or a custom role's name. */
export type Role = string;

export const BUILT_IN_ROLES = ["owner", "network_admin", "policy_admin", "helpdesk", "auditor"];

/** Permissions a custom role can include (every role can view; admins stays with owners). */
export const GRANTABLE = ["devices", "setup_keys", "users", "groups", "rules"] as const;

export interface AdminRole {
  name: string;
  description: string;
  permissions: string[];
  built_in: boolean;
  users: number;
  tokens: number;
}

export interface Me {
  id: string;
  username: string;
  display_name: string;
  role: Role | null;
  mfa_ok: boolean;
  totp_enabled: boolean;
  password_reset: boolean;
  mfa_at: number | null;
  /** What the role allows: view, devices, setup_keys, users, groups, rules, admins. */
  permissions?: string[];
}

export interface Device {
  id: string;
  name: string;
  user: string | null;
  os: string;
  ip: string;
  tags: string[];
  state: "pending" | "approved" | "revoked";
  created_at: number;
  last_seen: number | null;
  online: boolean;
  client_version: string;
  quarantine: string | null;
  quarantined_by_admin: boolean;
  posture: PostureResult[] | null;
  posture_at: number | null;
  server_posture: PostureResult[];
  signals: Signal[];
  advertised_routes: string[];
  approved_routes: string[];
  dns_name: string | null;
}

export interface Signal {
  attribute: string;
  value: boolean;
  source: string;
  at: number;
}

export interface PostureResult {
  name: string;
  ok: boolean;
  detail: string;
}

export interface User {
  id: string;
  username: string;
  display_name: string;
  role: Role | null;
  groups: string[];
  disabled: boolean;
  totp_enabled: boolean;
  locked: boolean;
  created_at: number;
  scim: boolean;
  ldap: boolean;
}

export interface Group {
  name: string;
  description: string;
  display_name: string | null;
  scim: boolean;
  ldap: boolean;
}

export interface LdapConfig {
  enabled: boolean;
  url: string;
  starttls: boolean;
  bind_dn: string;
  bind_password: string;
  ca_pem: string | null;
  user_base: string;
  user_filter: string;
  username_attr: string;
  display_name_attr: string;
  id_attr: string;
  group_base: string;
  group_filter: string;
  group_name_attr: string;
  member_attr: string;
  interval_minutes: number;
}

export interface LdapReport {
  at: number;
  ok: boolean;
  applied: boolean;
  dry_run: boolean;
  error: string | null;
  stopped: string | null;
  users_seen: number;
  groups_seen: number;
  created: number;
  updated: number;
  disabled: number;
  enabled: number;
  groups_created: number;
  memberships_added: number;
  memberships_removed: number;
  skipped: number;
  skipped_list: string[];
}

export interface LdapStatus {
  configured: boolean;
  enabled: boolean;
  users: number;
  groups: number;
  last: LdapReport | null;
}

export type Day = "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun";
export const DAYS: Day[] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

export interface Window {
  days: Day[];
  start: string;
  end: string;
}

export interface Schedule {
  tz: string;
  windows: Window[];
}

export interface RuleBody {
  name: string;
  enabled: boolean;
  position: number;
  src: string[];
  dst: string[];
  ports: string[];
  action: "allow" | "isolate";
  schedule: Schedule | null;
  valid_from: number | null;
  valid_until: number | null;
  require_posture: string[];
  remediation: boolean;
  requestable: boolean;
  max_request_minutes: number;
  mfa_max_age_minutes: number | null;
}

export interface Rule extends RuleBody {
  id: string;
  status: "active" | "off_schedule" | "not_started" | "ended" | "disabled" | "requestable";
}

export type CheckSpec =
  | { kind: "client_version"; min: string }
  | { kind: "os_version"; min_windows_build?: number | null; min_linux_kernel?: string | null; min_macos?: string | null }
  | { kind: "firewall" }
  | { kind: "disk_encryption" }
  | { kind: "process"; names: string[] }
  | { kind: "file"; path: string; sha256?: string | null }
  | { kind: "screen_lock"; max_idle_minutes?: number | null }
  | { kind: "secure_boot" }
  | { kind: "tpm" }
  | { kind: "domain"; domain?: string | null }
  | { kind: "registry"; key: string; value: string; equals?: string | null }
  | { kind: "device_certificate"; ca_pem: string; path?: string | null; key_path?: string | null }
  | { kind: "mdm"; provider?: string | null }
  | { kind: "source_network"; networks: string[] }
  | { kind: "external"; attribute: string; max_age_minutes?: number | null };

export interface PostureCheck {
  name: string;
  description: string;
  platforms: string[];
  spec: CheckSpec;
  required: boolean;
}

export interface AccessRequest {
  id: string;
  rule_id: string;
  rule_name: string;
  user_id: string;
  username: string;
  reason: string;
  minutes: number;
  state: "pending" | "approved" | "denied" | "cancelled" | "revoked";
  created_at: number;
  decided_by: string | null;
  decided_at: number | null;
  expires_at: number | null;
}

export interface Requestable {
  id: string;
  name: string;
  dst: string[];
  ports: string[];
  max_minutes: number;
  status: Rule["status"];
}

export interface MfaRule {
  id: string;
  name: string;
  dst: string[];
  ports: string[];
  mfa_max_age_minutes: number;
  requestable: boolean;
  status: Rule["status"];
  open_until: number | null;
}

export interface MfaRules {
  mfa_at: number | null;
  rules: MfaRule[];
}

/** "90 min", "8 h" or "2 days". */
export function minutesText(m: number): string {
  if (m % 1440 === 0) return m === 1440 ? "1 day" : `${m / 1440} days`;
  if (m % 60 === 0) return `${m / 60} h`;
  return `${m} min`;
}

export interface Passkey {
  id: string;
  name: string;
  created_at: number;
  last_used: number | null;
}

export interface SiemConfig {
  host: string;
  port: number;
  tls: boolean;
  ca_pem: string | null;
}

export interface OidcConfig {
  issuer: string;
  client_id: string;
  client_secret: string;
  redirect_url: string;
  username_claim: string;
  groups_claim: string | null;
  auto_create: boolean;
  trust_idp_mfa: boolean;
  ca_pem: string | null;
  label: string;
}

export interface SamlConfig {
  idp_entity_id: string;
  idp_sso_url: string;
  idp_certificate: string;
  sp_entity_id: string;
  acs_url: string;
  username_attribute: string | null;
  display_name_attribute: string | null;
  groups_attribute: string | null;
  auto_create: boolean;
  trust_idp_mfa: boolean;
  label: string;
}

export interface Settings {
  require_device_approval: boolean;
  require_mfa_for_enrolment: boolean;
  map_ttl_secs: number;
  session_idle_secs: number;
  session_max_secs: number;
  posture_interval_secs: number;
  dns_enabled: boolean;
  dns_domain: string;
  max_request_minutes: number;
  siem: SiemConfig | null;
  oidc: OidcConfig | null;
  ldap: LdapConfig | null;
  saml: SamlConfig | null;
  console_url: string;
  two_person_approval: boolean;
  lockdown_lan: string[];
  lockdown_kill_switch: string[];
}

export interface ChangeRequest {
  id: string;
  change: { op: string; [k: string]: unknown };
  before: Record<string, unknown> | null;
  requested_by: string;
  requested_via: string | null;
  created_at: number;
  state: "pending" | "approved" | "rejected" | "cancelled" | "failed" | "expired";
  decided_by: string | null;
  decided_at: number | null;
  note: string;
  expires_at: number;
}

export interface SetupKey {
  id: string;
  name: string;
  tags: string[];
  reusable: boolean;
  uses: number;
  expires_at: number;
  revoked: boolean;
  created_at: number;
}

export interface ApiToken {
  id: string;
  name: string;
  role: string;
  created_by: string;
  created_at: number;
  expires_at: number;
  last_used_at: number | null;
  revoked_at: number | null;
}

export interface AuditEntry {
  seq: number;
  at: number;
  actor: string;
  action: string;
  target: string;
  detail: unknown;
}

export function when(t: number | null | undefined): string {
  if (!t) return "never";
  return new Date(t * 1000).toLocaleString();
}

export function can(me: Me, what: "devices" | "keys" | "users" | "groups" | "rules" | "admins"): boolean {
  const perm = what === "keys" ? "setup_keys" : what;
  if (me.permissions) return me.permissions.includes(perm);
  // a controller older than custom roles
  const r = me.role;
  if (!r) return false;
  if (r === "owner") return true;
  const table: Record<string, string[]> = {
    network_admin: ["devices", "setup_keys", "users", "groups"],
    policy_admin: ["rules", "groups"],
    helpdesk: ["devices"],
  };
  return (table[r] ?? []).includes(perm);
}

/** Request state as the user sees it: approved grants that ran out read as ended. */
export function requestState(r: AccessRequest): string {
  if (r.state === "approved" && r.expires_at && r.expires_at * 1000 <= Date.now()) return "ended";
  return r.state;
}

// ---- base64url, for WebAuthn ------------------------------------------------

export function b64u(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64u(s: string): Uint8Array<ArrayBuffer> {
  const t = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(t.length);
  for (let i = 0; i < t.length; i++) out[i] = t.charCodeAt(i);
  return out;
}

/** Signs in with a passkey; the server sets the session cookie. */
export async function passkeySignIn(): Promise<void> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const o = await api.post<any>("/passkeys/login/begin");
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: unb64u(o.challenge),
      rpId: o.rpId,
      timeout: o.timeout,
      userVerification: o.userVerification,
      allowCredentials: [],
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("no passkey was chosen");
  const r = cred.response as AuthenticatorAssertionResponse;
  await api.post("/passkeys/login/finish", {
    id: b64u(cred.rawId),
    client_data_json: b64u(r.clientDataJSON),
    authenticator_data: b64u(r.authenticatorData),
    signature: b64u(r.signature),
    user_handle: r.userHandle ? b64u(r.userHandle) : null,
  });
}

/** Registers a new passkey for the signed-in user. */
export async function passkeyRegister(name: string): Promise<void> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const o = await api.post<any>("/me/passkeys/begin");
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: unb64u(o.challenge),
      rp: o.rp,
      user: { id: unb64u(o.user.id), name: o.user.name, displayName: o.user.displayName },
      pubKeyCredParams: o.pubKeyCredParams,
      timeout: o.timeout,
      attestation: "none",
      authenticatorSelection: o.authenticatorSelection,
      excludeCredentials: o.excludeCredentials.map((c: { id: string }) => ({ type: "public-key", id: unb64u(c.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("no passkey was created");
  const r = cred.response as AuthenticatorAttestationResponse;
  await api.post("/me/passkeys/finish", {
    name,
    client_data_json: b64u(r.clientDataJSON),
    attestation_object: b64u(r.attestationObject),
  });
}
