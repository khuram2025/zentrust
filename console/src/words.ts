// One name for each concept the console shows, so every page says the same thing.
import type { Consequence, HealthStatus, PairState, PathPolicy, RouteView, Severity, UpkeepItem } from "./api";

export const HEALTH: Record<HealthStatus, [badge: string, text: string]> = {
  healthy: ["approved", "Healthy"],
  at_risk: ["pending", "At risk"],
  unknown: ["pending", "Not reported"],
  unhealthy: ["revoked", "Unhealthy"],
};

/** How something the appliance needs is doing. */
export const UPKEEP: Record<UpkeepItem["state"], [badge: string, text: string]> = {
  ok: ["approved", "OK"],
  warning: ["pending", "Warning"],
  critical: ["revoked", "Critical"],
  unknown: ["", "Unknown"],
};

export const SEVERITY: Record<Severity, string> = { warning: "Warning", critical: "Critical" };

/** What happens to a member that falls short of its network's health profile, mildest first. */
export const CONSEQUENCE: Record<Consequence, string> = {
  warn: "Warn only",
  remediation: "Remediation rules only",
  block_network: "Block this network",
  quarantine: "Quarantine the device",
};

export const PATH_STATE: Record<PairState, [badge: string, text: string]> = {
  direct: ["approved", "Direct"],
  relay: ["pending", "Relayed"],
  mixed: ["pending", "Mixed"],
  offline: ["", "Offline"],
  unknown: ["", "No report"],
};

export const PATH_POLICY: Record<PathPolicy, [text: string, help: string]> = {
  automatic: ["Automatic", "Start on the relay and go direct once the peer answers."],
  direct_preferred: ["Prefer direct", "As automatic, and keep trying direct paths harder."],
  relay_only: ["Relay only", "Never connect directly; all traffic goes through the relay."],
};

export const RELAY_REASON: Record<string, string> = {
  policy_relay_only: "network allows the relay only",
  local_relay_only: "set to relay only on the device",
  udp_blocked: "UDP blocked",
  no_candidates: "no address to try",
  probing: "still probing",
  direct_lost: "direct path lost",
  no_response: "peer did not answer",
  symmetric_nat_suspected: "strict NAT suspected",
  peer_offline: "peer offline",
  symmetric_nat_both: "strict NAT on both sides",
  unknown: "reason not reported",
};

/** What to change so that the pair connects directly. */
export const RELAY_FIX: Record<string, string> = {
  policy_relay_only: "A network both are in allows only the relay. Change its path policy if direct connections are wanted.",
  local_relay_only: "The client on this device was started with its relay only option. Remove the option there.",
  udp_blocked: "The firewall on this device's network blocks UDP. Allow outgoing UDP there.",
  no_candidates: "The other device has not said where it can be reached. Check its network connection and restart its client.",
  probing: "The devices are still trying. This takes up to a minute after one of them connects.",
  direct_lost: "A direct path worked before and stopped. The devices keep trying. If it happens often, look for an unstable link or a firewall that closes idle UDP connections.",
  no_response: "Check the firewall and NAT rules for the configured UDP port at one end (Windows Connect uses 41746).",
  symmetric_nat_suspected: "The router may change ports per destination. Check NAT rules for the configured UDP port at one end (Windows Connect uses 41746).",
  symmetric_nat_both: "The router may change ports per destination. Check NAT rules for the configured UDP port at one end (Windows Connect uses 41746).",
  unknown: "Test the connection to see what is answered.",
};

export const ROUTE_LIVE: Record<RouteView["live"], [badge: string, text: string]> = {
  active: ["approved", "Primary"],
  standby: ["sel", "Standby"],
  held: ["pending", "Held down"],
  unreachable: ["revoked", "Target not answering"],
  offline: ["revoked", "Offline"],
  withdrawn: ["", "Withdrawn"],
  paused: ["pending", "Paused"],
  not_approved: ["pending", "Not approved"],
  gateway_unavailable: ["revoked", "Gateway unavailable"],
  draft: ["", "Draft"],
};

export const ROUTE_APPROVAL: Record<RouteView["approval"], string> = {
  approved: "Approved",
  pending: "Waiting for approval",
  rejected: "Declined",
  draft: "Draft",
};

/**
 * A network's default ("Members can reach each other"), as a short state: open between members on every
 * port, or only where a rule allows it.
 */
export const MEMBERS_REACH = {
  title: "Between members",
  on: "Open",
  off: "Rules only",
  onHelp: "Members can reach each other on every port.",
  offHelp: "Members reach each other only where a rule allows it.",
};

/** How a gateway forwards a route's traffic; null (unknown) shows as a dash. */
export const ROUTE_MODE: Record<"nat" | "routed", [text: string, help: string]> = {
  nat: ["NAT", "The gateway sends traffic from its own address on the destination network."],
  routed: ["Routed", "Traffic keeps its overlay address; the destination network needs a route back."],
};

/** What decided a connection, in the flow log and in explanations. */
export const DECIDED_BY: Record<string, string> = {
  rule: "Rule",
  network_default: "Members can reach each other",
  isolate: "Isolation rule",
  quarantine: "Quarantine",
  condition: "Unmet rule condition",
  no_gateway: "No gateway",
  default_deny: "No rule allows it",
  unattributed: "Not attributed",
};

export function rtt(us: number | null | undefined): string {
  if (us == null) return "";
  return us < 1000 ? "<1 ms" : Math.round(us / 1000) + " ms";
}

/** Where a device or person came from. Behind the cloud tunnel every connection arrives from this machine. */
export const cameFrom = (ip: string) => (/^(127\.|::1$|::ffff:127\.)/.test(ip) ? "the Zentryc cloud connection" : ip);

/** "2 min ago" for recent times, else the date and time. */
export function ago(t: number | null | undefined, now = Date.now() / 1000): string {
  if (!t) return "never";
  const s = Math.max(0, Math.round(now - t));
  if (s < 60) return s + " s ago";
  if (s < 3600) return Math.round(s / 60) + " min ago";
  if (s < 86400) return Math.round(s / 3600) + " h ago";
  return new Date(t * 1000).toLocaleString();
}
