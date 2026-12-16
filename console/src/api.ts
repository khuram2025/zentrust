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

export type Role = "owner" | "network_admin" | "policy_admin" | "helpdesk" | "auditor";

export interface Me {
  id: string;
  username: string;
  display_name: string;
  role: Role | null;
  mfa_ok: boolean;
  totp_enabled: boolean;
  password_reset: boolean;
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
}

export interface Group {
  name: string;
  description: string;
}

export interface Rule {
  id: string;
  name: string;
  enabled: boolean;
  position: number;
  src: string[];
  dst: string[];
  ports: string[];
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
