// Thin client for the controller's admin API. Every state change carries the
// X-ZenTrust header the server requires against cross-site requests.

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: "same-origin",
    headers: {
      "content-type": "application/json",
      ...(method === "GET" ? {} : { "x-zentrust": "1" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  if (res.status === 204 || res.status === 201) return undefined as T;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText);
  return data as T;
}

export const api = {
  get: <T>(p: string, signal?: AbortSignal) => call<T>("GET", p, undefined, signal),
  post: <T>(p: string, b: unknown = {}) => call<T>("POST", p, b),
  put: <T>(p: string, b: unknown) => call<T>("PUT", p, b),
  patch: <T>(p: string, b: unknown) => call<T>("PATCH", p, b),
  del: <T>(p: string) => call<T>("DELETE", p),
};

export type Role = "owner" | "network_admin" | "policy_admin" | "helpdesk" | "auditor";

export interface Me {
  id: string;
  username: string;
  display_name: string;
  role: Role | null;
  mfa_ok: boolean;
  totp_enabled: boolean;
  password_reset: boolean;
  mfa_at: number | null;
  /** Console sign-in needs a second factor. */
  mfa_required: boolean;
  min_password_length: number;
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
  control_source?: { kind: "socket"; address: string }
    | { kind: "local_proxy" | "stale" | "offline" | "unknown" };
  server_posture: PostureResult[];
  /** Failing checks that take access away now; other failures are report only or in their grace period. */
  limited_by: string[];
  signals: Signal[];
  advertised_routes: string[];
  approved_routes: string[];
  appliance_routes?: Record<string, string>;
  dns_name: string | null;
  /** When the device's access ends, if it does; it then reaches nothing until it is renewed. */
  access_until: number | null;
  access_ended: boolean;
  /** An administrator decided that it does not end. */
  access_unlimited: boolean;
  /** Removed once it has been offline for an hour. */
  temporary: boolean;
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

/** A condition on a device, or a group of them. */
export type When =
  | { all: When[] }
  | { any: When[] }
  | { health: { least: "healthy" | "at_risk"; network?: string | null } }
  | { posture: { check: string } }
  | { os: { platforms: string[] } }
  | { client: { at_least: string } }
  | { checked_in: { within_minutes: number } };

export interface RuleBody {
  name: string;
  enabled: boolean;
  position: number;
  src: string[];
  dst: string[];
  ports: string[];
  action: RuleAction;
  /** The network whose rule set holds the rule; absent or null for the global rules. */
  network?: string | null;
  /** Connections the rule decides go to the flow log. */
  log?: boolean;
  /** Allow rules of a network: the least health a source needs in that network. */
  min_health?: "healthy" | "at_risk" | null;
  /** Allow rules: what source and destination devices must meet. */
  src_when?: When | null;
  dst_when?: When | null;
  schedule: Schedule | null;
  valid_from: number | null;
  valid_until: number | null;
  require_posture: string[];
  remediation: boolean;
  requestable: boolean;
  max_request_minutes: number;
  mfa_max_age_minutes: number | null;
}

export type RuleAction = "allow" | "deny" | "isolate";

export interface Rule extends RuleBody {
  id: string;
  status: "active" | "off_schedule" | "not_started" | "ended" | "disabled" | "requestable";
  /** In the firewall views: connections reporting devices counted for the rule, and the last one. */
  hits?: number;
  last_hit_at?: number | null;
  /** A network's "members can reach each other" rule, shown read-only. */
  builtin?: boolean;
}

// ---- firewall --------------------------------------------------------------

export interface NetworkFirewall {
  network_id: string;
  members_can_reach: boolean;
  default_rule: Rule;
  rules: Rule[];
  /** The global rules that also apply to members, by id. */
  inherited: string[];
}

export interface FirewallHits {
  rules: { rule_id: string; name: string; network: string | null; hits: number; last_hit_at: number }[];
  default_deny: { hits: number; last_hit_at: number | null };
  reporting_devices: number;
  lost: number;
  rate_limited: number;
}

export interface Flow {
  id: number;
  at: number;
  first_at: number;
  reporter: string;
  src_device: string | null;
  dst_device: string | null;
  src_ip: string;
  dst_ip: string;
  network_id: string | null;
  proto: string;
  port: number | null;
  action: "allow" | "deny";
  rule_id: string | null;
  decided_by: string;
  count: number;
}

export interface FirewallSettings {
  reporting: boolean;
  report_interval_secs: number;
  flow_log_days: number;
  flow_log_max_rows: number;
  device_rows_per_minute: number;
  log_default_denies: boolean;
}

export type HealthStatus = "healthy" | "at_risk" | "unknown" | "unhealthy";

/** A rule condition a device does not meet, as an explanation gives it. */
export type Unmet =
  | { condition: "inactive" | "quarantined" | "other_user" }
  | { condition: "not_member"; network: string }
  | { condition: "network_limited"; network: string; limit: string | null }
  | { condition: "posture"; missing: string[] }
  | { condition: "health"; network: string; required: HealthStatus; actual: HealthStatus | null }
  | { condition: "os"; allowed: string[]; actual: string }
  | { condition: "client"; required: string; actual: string }
  | { condition: "checked_in"; within_minutes: number; silent_secs: number | null }
  | { condition: "any_of"; of: Unmet[] }
  | { condition: string; [k: string]: unknown };

export interface ExplainStep {
  rule: string;
  name: string;
  action: RuleAction;
  network: string | null;
  /** `quarantined` marks the source's quarantine, listed first; it is not a rule (its id is all zeros). */
  effect: "allows" | "denies" | "isolates" | "not_applied" | "quarantined";
  side?: string;
  unmet?: Unmet;
  reason?: string;
  log: boolean;
}

export interface Explanation {
  allowed: boolean;
  decision: { kind: string; rule?: string };
  decided_by: string;
  steps: ExplainStep[];
  dst_ip: string;
  dst_device: string | null;
  gateway: string | null;
  quarantine: string | null;
}

// ---- health profiles ---------------------------------------------------------

export type Severity = "warning" | "critical";
export type Consequence = "warn" | "remediation" | "block_network" | "quarantine";

export interface ProfileCheck {
  check: string;
  severity: Severity;
  grace_minutes: number;
}

export interface HealthProfile {
  id: string;
  name: string;
  description: string;
  checks: ProfileCheck[];
  networks: string[];
  created_at: number;
  updated_at: number;
}

export interface NetworkRequirement {
  profile_id: string;
  profile: string | null;
  on_unhealthy: Consequence;
  on_at_risk: Consequence;
  /** When the member statuses were judged. */
  at: number;
  members: MemberHealth[];
}

/** What each health state may reach in a network, rule by rule. */
export interface HealthTiers {
  states: { status: HealthStatus; consequence: Consequence; devices: { id: string; name: string }[] }[];
  /** Members without a health status here. */
  unjudged: number;
  rules: { rule: Rule; access: Record<HealthStatus, "yes" | "depends" | "no">; draft: number | null }[];
  /** Deny and isolation rules, which apply whatever the health. */
  restrictions: number;
}

/** One approved member's health in a network that requires a profile. */
export interface MemberHealth {
  device: string;
  name: string;
  state: string;
  status: HealthStatus;
  consequence: Consequence;
  failing: { name: string; severity: Severity; outcome: "fail" | "unknown"; detail?: string; failing_since: number | null;
    grace_until: number | null; in_grace: boolean; counts: boolean }[];
  next_change: number | null;
}

export interface CheckState {
  name: string;
  severity: Severity;
  outcome: "pass" | "fail" | "unknown" | "not_applicable";
  detail?: string;
  failing_since: number | null;
  grace_until: number | null;
  in_grace: boolean;
  counts: boolean;
}

export interface NetworkHealth {
  network_id: string;
  network: string;
  profile_id: string;
  profile: string;
  status: HealthStatus;
  consequence: Consequence;
  on_unhealthy: Consequence;
  on_at_risk: Consequence;
  checks: CheckState[];
  next_change: number | null;
}

export interface DeviceHealth {
  device: string;
  at: number;
  worst: HealthStatus | null;
  quarantine: string | null;
  networks: NetworkHealth[];
}

export interface HealthChange {
  at: number;
  network_id: string;
  profile_id: string;
  from: HealthStatus | null;
  to: HealthStatus;
  consequence: Consequence;
  checks: unknown;
}

// ---- routes ------------------------------------------------------------------

export interface RouteView {
  id: string;
  destination: string;
  kind: "appliance" | "subnet" | "exit";
  gateway: string;
  gateway_name: string;
  gateway_online: boolean;
  scope: "global" | "network";
  network: string | null;
  network_name: string | null;
  mode: "nat" | "routed" | null;
  priority: number;
  priority_set: boolean;
  approval: "approved" | "pending" | "rejected" | "draft";
  live: "active" | "standby" | "held" | "unreachable" | "offline" | "withdrawn" | "paused" | "not_approved" | "gateway_unavailable" | "draft";
  reason: string | null;
  managed_in: "appliance" | "device";
  advertised: boolean;
  /** A firewall rule that applies now names the destination. */
  ruled: boolean;
  rules: { id: string; name: string; network: string | null }[];
  /** What the gateway checks behind the route, and what it found. */
  check: RouteCheck | null;
  /** Other approved routes that share addresses with this one, in words. */
  overlaps: string[];
}

export interface RouteCheck {
  address: string;
  port: number | null;
  state: "ok" | "failing" | "waiting" | "silent";
  since: number | null;
  rtt_ms: number | null;
  detail: string;
}

/** Routes of approved devices with `tag` inside `prefix` need no approval. */
export interface RouteTrust {
  id: string;
  tag: string;
  prefix: string;
  devices: { id: string; name: string; routes: string[] }[];
}

/** Which way traffic from a device to an address goes, and why. */
export interface PathTo {
  device: string;
  address: string;
  kind: "self" | "device" | "gateway" | "own_gateway" | "blocked" | "unused" | "outside";
  summary: string;
  peer?: { id: string; name: string; online: boolean };
  route?: string;
  ports: string[];
  rules: { id: string; name: string }[];
  considered: { destination: string; gateway: string | null; gateway_name: string | null; used: boolean; reason: string;
    candidates?: { gateway: string; name: string; chosen: boolean; reason: string }[] }[];
  notes: string[];
}

export interface NetworkRoute extends RouteView {
  relation: "own" | "inherited" | "overridden";
  overridden_by: string[];
}

export interface RouteApproval {
  id: string;
  two_person?: boolean;
  title: string;
  destination: string;
  kind: string;
  gateway: string;
  gateway_name: string;
  gateway_online: boolean;
  scope: string;
  network: string | null;
  network_name: string | null;
  managed_in: string;
  blocked: string | null;
  overlaps: string[];
}

export interface EffectiveRoute {
  destination: string;
  status: "granted" | "no_rule" | "no_gateway" | "self";
  reason: string;
  gateway?: string;
  gateway_name?: string;
  scope?: "global" | "network";
  network_name?: string | null;
  why_gateway?: string;
  rules?: { id: string; name: string }[];
  candidates: { gateway: string; name: string; chosen: boolean; reason: string }[];
}

// ---- paths -------------------------------------------------------------------

export type PathPolicy = "automatic" | "direct_preferred" | "relay_only";
export type PairState = "direct" | "relay" | "mixed" | "offline" | "unknown";

export interface PathSide {
  direct: boolean;
  rtt_us?: number | null;
  relay_reason?: string | null;
  policy?: PathPolicy;
}

export interface PathSummary {
  pairs: number;
  direct: number;
  relay: number;
  mixed: number;
  offline: number;
  unknown: number;
  direct_ratio?: number;
}

export interface Paths {
  at: number;
  summary: PathSummary;
  networks: { id: string; name: string; policy: PathPolicy; members: number; summary: PathSummary }[];
  devices: Record<string, { name: string; online: boolean; agent: string; reported: number | null; net: { nat: string } | null }>;
  pairs: { a: string; b: string; state: PairState; a_side?: PathSide; b_side?: PathSide; relay_rtt_us?: number; networks: string[]; policy: PathPolicy }[];
}

/** Per hour: averages of the devices, totals of the rest. */
export interface OverviewHistory {
  since: number;
  hours: { at: number; online: number | null; attention: number | null; bytes: number; allowed: number; denied: number }[];
  /** Whether devices report connections; without it none are counted. */
  reporting: boolean;
}

/** Hours in which a sample was taken; `rtt_us` is their average. */
export interface PathHistory {
  since: number;
  hours: { at: number; direct: number; relay: number; rtt_us: number | null }[];
  direct_ratio: number | null;
}

export interface ProbeTally {
  sent: number;
  answered: number;
  rtt_us?: number;
}

export interface PathTestSide {
  device: string;
  progress: "running" | "done" | "offline" | "unsupported" | "no_answer";
  result: { direct: boolean; relay_reason?: string; relay: ProbeTally; addresses: { kind: string; probes: ProbeTally }[];
    /** Pings answered by the other device's system rather than its client; none sent when no rule allows them, absent from older clients. */
    ping?: ProbeTally } | null;
}

export interface PathTest {
  id: string;
  at: number;
  running: boolean;
  policy: PathPolicy;
  verdict: "direct" | "relay" | "no_path" | "unclear" | null;
  a: PathTestSide;
  b: PathTestSide;
}

export interface DevicePaths {
  id: string;
  name: string;
  online: boolean;
  agent: string;
  reported: number | null;
  peers: {
    peer: string;
    name: string | null;
    online: boolean;
    state: PairState;
    rtt_us: number | null;
    relay_rtt_us?: number | null;
    relay_reason: string | null;
    reported_policy: PathPolicy | null;
    policy: PathPolicy;
    networks: string[];
    handshake_secs: number | null;
  }[];
}

// ---- how devices reach the controller ----------------------------------------
// The control connection only. How devices reach each other is in `Paths`.

/** What a device says about its connection to the controller, from client 0.0.65. */
export interface ControlReport {
  /** `enrolled`: at the address it was enrolled with. A newer client may send another word, also as `fallback`. */
  path: string;
  gateway?: string;
  rtt_us?: number;
  since?: number;
  /** Why it uses no direct path. */
  fallback?: string;
}

/** Where devices may look for the controller before they use a gateway. */
export interface DirectAccess {
  lan: boolean;
  private: string[];
  public: string[];
  /** Ask the router for a public port; absent where the controller cannot. */
  router_port?: boolean;
}

export interface RouterPort {
  state: "off" | "asking" | "mapped" | "not_public" | "refused";
  addr?: string;
}

export interface Connectivity {
  settings: DirectAccess;
  /** What devices are told now, preferred first. */
  endpoints: { kind: "lan" | "wan"; addr: string }[];
  /** Why they are told nothing: `off`, `no_address`, `not_registered`, `license_ended`, `unreadable`. */
  withheld: string | null;
  router_port?: RouterPort;
  /** Connected devices, each once. */
  clients: { connected: number; lan: number; wan: number; gateway: number };
  /** By device id: `path` and `address` as the controller sees them, `reported` as the device says. */
  devices: Record<string, { path: "lan" | "wan" | "gateway" | "unknown"; address: string | null; heard: number; reported: ControlReport | null }>;
}

const CONNECTIVITY = "/v1/connectivity";

/** How devices reach the controller; null from one that does not say, before 0.0.65. */
export async function readConnectivity(): Promise<Connectivity | null> {
  try {
    // such a controller answers an address it does not know with a 404 or with the console's own page
    const view = await api.get<Partial<Connectivity>>(CONNECTIVITY);
    return view.clients ? (view as Connectivity) : null;
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return null;
    throw e;
  }
}

/** Saves what `change` makes of the present settings, which someone else may have changed meanwhile. */
export async function saveDirectAccess(change: (now: DirectAccess) => DirectAccess): Promise<Connectivity> {
  const now = await api.get<Connectivity>(CONNECTIVITY);
  return api.put<Connectivity>(CONNECTIVITY, change(now.settings));
}

export type CheckSpec =
  | { kind: "software"; name: string; min?: string | null }
  | { kind: "client_version"; min: string }
  | { kind: "os_version"; min_windows_build?: number | null; min_linux_kernel?: string | null; min_macos?: string | null }
  | { kind: "defender" }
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
  network_id?: string;
  device_id?: string;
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
  /** The flow log goes there too. */
  flows: boolean;
}

export type NoticeKind = "device_blocked" | "gateway_down" | "approval_waiting" | "rule_ending" | "access_ending" | "license_ending"
  | "backup_failed" | "backup_missed" | "storage_low" | "update_expiring" | "appliance_silent";

/** One thing the appliance needs, judged by the controller. "unknown": the appliance could not tell. */
export interface UpkeepItem {
  id: "report" | "backup" | "backup_run" | "storage" | "license" | "update";
  name: string;
  state: "ok" | "warning" | "critical" | "unknown";
  text: string;
  fix?: string;
  link: string;
}

/** Where administrators are told what needs them. Secrets arrive empty; sent back empty, the stored one stays. */
export interface NoticeSettings {
  webhook: { url: string; ca_pem: string | null; host?: string } | null;
  email: {
    host: string;
    port: number;
    security: "tls" | "starttls" | "none";
    username: string;
    password: string;
    has_password?: boolean;
    from: string;
    to: string[];
    ca_pem: string | null;
  } | null;
  kinds: NoticeKind[];
}

/** How a channel did last. */
export interface NoticeChannel {
  sent_at: number | null;
  error: string | null;
}

export interface Notice {
  id: number;
  kind: NoticeKind;
  title: string;
  link: string;
  at: number;
  ended_at: number | null;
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
  /** Days until a device a user enrolled has to be renewed; 0: never. */
  device_access_days: number;
  require_mfa_for_enrolment: boolean;
  require_mfa_for_console: boolean;
  min_password_length: number;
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

/** A named list of devices, addresses or services that rules use as `object:ID`. */
export interface PolicyObject {
  id: string;
  name: string;
  kind: "devices" | "addresses" | "services";
  members: string[];
  description: string;
  updated_at: number;
  used_by: { id: string; name: string; network: string | null }[];
}

/** Why a rule does nothing, as far as the rules themselves tell. */
export type Hint =
  | { kind: "covered" | "blocked"; rule: string; name: string }
  | { kind: "no_device"; side: "source" | "destination" }
  | { kind: "unused"; days: number };

export interface RuleSetDraft {
  revision: number;
  updated_by: string;
  updated_at: number;
  /** The rules that apply changed after the draft was started. */
  stale: boolean;
  members_can_reach: boolean | null;
  rules: Rule[];
  changes: { id: string; name: string; kind: "added" | "changed" | "removed" }[];
  hints: Record<string, Hint[]>;
  problems: { id: string; name: string; message: string }[];
}

export interface RuleSetVersion {
  number: number;
  at: number;
  by: string;
  source: "start" | "edit" | "publish" | "restore";
  note: string;
  rules: number | null;
  live: boolean;
}

export interface RuleSet {
  network: string | null;
  members_can_reach: boolean | null;
  hints: Record<string, Hint[]>;
  /** For a network: the global rules that also apply to its members, by id. */
  inherited: string[] | null;
  draft: RuleSetDraft | null;
  versions: RuleSetVersion[];
}

export interface TestResult {
  id: string;
  name: string;
  expect: "allowed" | "blocked";
  status: "pass" | "fail" | "empty";
  pairs: number;
  failed: number;
  held: number;
  examples: { from: string; to: string; rule: string | null }[];
  too_many?: boolean;
  /** In a review: whether it fails with the rules that apply now too. */
  fails_now?: boolean;
}

export interface AccessTest {
  id: string;
  name: string;
  src: string;
  dst: string;
  proto: string;
  port: number | null;
  expect: "allowed" | "blocked";
  result: TestResult;
}

/** What publishing a draft, or going back to a version, would change. */
export interface RuleSetReview {
  over: string;
  problems: { id: string; name: string; message: string }[];
  changes: { id: string; name: string; kind: "added" | "changed" | "removed"; before: RuleBody | null; after: RuleBody | null }[];
  members_can_reach: { before: boolean; after: boolean } | null;
  impact: Impact | null;
  tests: TestResult[];
}

/** What differs for devices between the policy that applies and another. */
export interface Impact {
  before: number;
  after: number;
  affected: string[];
  gain: string[];
  lose: string[];
  changes: { from: string; to: string; before: Granted[] | null; after: Granted[] | null }[];
  quarantine: { name: string; before: string | null; after: string | null }[];
}
export type Granted = { net: string; ports: string[]; until?: number };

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
  /** The network a device joins when it enrolls with the key. */
  network_id: string | null;
  /** Its devices are removed once they have been offline for an hour. */
  temporary: boolean;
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

/** A deadline: the time alone when it falls today, otherwise the date and time. */
export function deadline(t: number): string {
  const d = new Date(t * 1000);
  return d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString() : d.toLocaleString();
}

export function can(me: Me, what: "devices" | "keys" | "users" | "groups" | "rules" | "admins"): boolean {
  const r = me.role;
  if (!r) return false;
  if (r === "owner") return true;
  const table: Record<Role, string[]> = {
    owner: [],
    network_admin: ["devices", "keys", "users", "groups"],
    policy_admin: ["rules", "groups"],
    helpdesk: ["devices"],
    auditor: [],
  };
  return table[r].includes(what);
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
