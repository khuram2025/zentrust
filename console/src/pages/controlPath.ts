// How devices reach the controller, in counts and plain words. How they reach each other is a separate thing
// with words of its own (words.ts, PATH_STATE). No imports at run time: e2e/control-path.mjs tests this file.
import type { Connectivity, ControlReport, Device, DirectAccess, RouterPort } from "../api";

/** By what the controller sees: `[badge, text, what it means]`. */
export const CONTROL_PATH: Record<string, [badge: string, text: string, help: string]> = {
  lan: ["approved", "Private network", "Connects to the controller itself, on the private network."],
  wan: ["approved", "Public address", "Connects to the controller itself, over the internet."],
  gateway: ["sel", "Gateway", "A gateway carries the encrypted connection to the controller."],
  unknown: ["", "Not known", "The controller cannot tell how this device reaches it."],
};
// only own keys: a word from a device or a newer controller may also be the name of something every object has
const known = <T>(table: Record<string, T>, key: string): T | undefined => (Object.hasOwn(table, key) ? table[key] : undefined);
const pathOf = (path: string) => known(CONTROL_PATH, path) ?? CONTROL_PATH.unknown;

/** Why a device uses no direct path, and what helps. */
const FALLBACK: Record<string, [why: string, fix: string]> = {
  no_address: ["The controller gave it no direct address.", "Turn on the private network or approve a public address under Direct access."],
  refused: ["Nothing accepts connections at the direct address.", "Check the address and its port under Direct access, and where a port forward leads."],
  unreachable: ["It has no route to the direct address.", "That is normal away from the controller's network. On that network, check the routes in between."],
  timed_out: ["The direct address does not answer.", "That is normal away from the controller's network. On that network, look for a firewall that blocks TCP to the controller's port."],
  wrong_identity: ["Something else answered at the direct address, so the device did not use it.", "That is normal on another network with the same addresses. On the controller's network, look for a duplicate address or a proxy that opens TLS."],
  inside_tunnel: ["The direct address is reached only through a ZenTrust network.", "The connection to the controller cannot depend on one. Leave the controller's address out of the published route if devices should connect directly."],
  failed: ["The direct address answered, but the connection was not completed.", "Look for a firewall or proxy in between that inspects or ends TLS connections."],
  unstable: ["The direct connection kept breaking.", "The device returns to it by itself after several good checks. Look for a weak link or a firewall that closes connections early."],
};
/** The same where a public address is told: such a device should reach that one from anywhere. */
const FORWARD = "Check that the approved public address is right and that its port is forwarded to the controller. If this device is on the controller's network, look for a firewall in between.";
const AWAY: Record<string, string> = { unreachable: FORWARD, timed_out: FORWARD };
/** Why a device uses no direct path, given what the controller tells devices now. */
export function fallbackText(reason: string, told?: Pick<Connectivity, "endpoints" | "withheld">): [why: string, fix: string] {
  if (reason === "no_address" && told?.withheld) return withheldText(told.withheld);
  if (reason === "no_address" && told?.endpoints.length) return ["The controller gave it no direct address yet.", "It gets the address with its next network map."];
  const [why, fix] = known(FALLBACK, reason) ?? ["The device gave a reason this console does not know.", "Update the controller to see it."];
  return [why, (told?.endpoints.some((e) => e.kind === "wan") && known(AWAY, reason)) || fix];
}

/** Why devices are told no direct address, and what to do. */
const WITHHELD: Record<string, [why: string, fix: string]> = {
  off: ["No private or public address is turned on.", "Turn on the private network or add an address. Until then devices use a gateway."],
  no_address: ["The controller knows no private address of its own.", "Add one below with its port, such as 10.9.0.5:8443."],
  not_registered: ["This controller's registration with Zentryc is not active.", "Check the connection under Cloud connectivity."],
  license_ended: ["The license ended.", "Renew it, and devices are told the saved addresses again."],
  unreadable: ["The registration of this appliance cannot be read.", "Select Check connection under Cloud connectivity. If that does not help, contact support."],
};
export const withheldText = (reason: string): [why: string, fix: string] =>
  known(WITHHELD, reason) ?? ["The controller gave a reason this console does not know.", "Reload the console, or update it with the controller."];

/** What came of asking the router for a port; nothing where the controller does not ask. It starts a moment after the setting. */
export function routerText(r: RouterPort | undefined, wanted = false): string {
  switch (r?.state) {
    case undefined: return "";
    case "off": return wanted ? "Asking the router…" : "";
    case "asking": return "Asking the router…";
    case "mapped": return "The router forwards " + r.addr + " to this controller.";
    case "not_public": return "The router forwards a port, but its own address is not public: another router or the provider is in between. Devices keep the gateway.";
    case "refused": return "No router offers this, or it refused. Forward a port yourself and add the public address, or turn this off.";
    default: return "The router's answer is not known to this console.";
  }
}

export type Reach = { connected: number; lan: number; wan: number; gateway: number; unknown: number; note: string };

/** Connected devices by the way they reach the controller, each once. */
export function reachOf({ clients: c }: Connectivity): Reach {
  const unknown = Math.max(0, c.connected - c.lan - c.wan - c.gateway);
  const note = !c.connected ? "No device is connected now."
    : !c.gateway && !unknown ? "No device uses a gateway now. That is normal while devices connect to the controller itself."
    : c.gateway === c.connected ? "Every connected device uses a gateway now."
    : "";
  return { connected: c.connected, lan: c.lan, wan: c.wan, gateway: c.gateway, unknown, note };
}

/**
 * Devices that use a gateway now and say it is `host`. `silent` ones use a gateway without saying which; if
 * that is all of them, the number is not known (null) rather than zero.
 */
export function namedBy(c: Connectivity, host: string): { count: number | null; silent: number } {
  const names = Object.values(c.devices).filter((d) => d.path === "gateway").map((d) => d.reported?.gateway?.toLowerCase());
  const silent = names.filter((n) => !n).length;
  return { count: silent && silent === names.length ? null : names.filter((n) => n === host.toLowerCase()).length, silent };
}

type Tunnels = { busy?: number; available?: number; limit?: number; capacity_rejections?: number };
/** One gateway as the appliance last heard it. `ready` counts its open tunnels, waiting and in use. */
export type GatewayRow = Tunnels & { host: string; primary: boolean; online: boolean; latency_ms: number | null; ready: number; clients: number };
type Gateways = Tunnels & { ready?: number; clients?: number; gateways?: GatewayRow[] };

/** The gateway an older appliance's single numbers are from: the primary, or the first other one that answers. */
const answering = (rows: GatewayRow[]) => rows.find((g) => g.primary && g.online) ?? rows.find((g) => g.online);

/** Which gateway counted the summary's `clients`; null if that cannot be told. */
export function countedOn(d: Gateways): string | null {
  const rows = d.gateways ?? [], first = answering(rows);
  return (first?.clients === d.clients ? first : rows.find((g) => g.online && g.clients === d.clients))?.host ?? null;
}

/**
 * The appliance's tunnels. A tunnel belongs to one gateway, so they add up, unlike clients. An older appliance
 * tells how many wait or are in use for one gateway only: `of` then names it. `dry` gateways have none waiting.
 */
export function tunnelsOf(d: Gateways): { open: number; waiting?: number; busy?: number; limit?: number; rejected?: number; of: string; dry: string[] } {
  const live = (d.gateways ?? []).filter((g) => g.online);
  const sum = (pick: (g: GatewayRow) => number | undefined) => live.reduce((n, g) => n + (pick(g) ?? 0), 0);
  if (live.length && live.every((g) => g.available != null))
    return { open: sum((g) => g.ready), waiting: sum((g) => g.available), busy: sum((g) => g.busy), limit: Math.max(...live.map((g) => g.limit ?? 0)),
      rejected: sum((g) => g.capacity_rejections), of: "", dry: live.filter((g) => !g.available).map((g) => g.host) };
  if (d.available == null) return { open: d.ready ?? 0, of: "", dry: [] };
  const of = answering(live)?.host ?? "one gateway";
  return { open: d.ready ?? 0, waiting: d.available, busy: d.busy ?? 0, limit: d.limit, rejected: d.capacity_rejections ?? 0, of, dry: d.available ? [] : [of] };
}

export type ControlLine = {
  badge: string; text: string; help: string;
  /** Where the controller sees the device connect from. */
  address?: string;
  gateway?: string; rtt_us?: number; since?: number;
  why?: string; fix?: string; note?: string;
};
const direct = (path: string) => (path === "lan" || path === "wan" ? true : path === "gateway" ? false : null);

/**
 * How one device reaches the controller. The path is what the controller sees. Latency, time and reason come from
 * the device's own report, and only if that is about the same path: a report can be older than a move. The enrolled
 * address may be either; and a router can rewrite the address in between, so private and public count as the same.
 */
export function controlLine(c: Connectivity, d: Pick<Device, "id" | "online" | "control_source">): ControlLine {
  const seen = known(c.devices, d.id);
  if (!seen) {
    const [badge, text] = CONTROL_PATH.unknown;
    return d.online ? { badge, text, help: "The path shows in a moment." } : { badge: "", text: "Not connected", help: "The path shows once the device connects." };
  }
  const [badge, text, help] = pathOf(seen.path);
  if (d.control_source?.kind === "stale")
    return { badge: "pending", text: "No recent answer", help: "The controller has not heard from this device lately. Its last path: " + text.toLowerCase() + "." };
  const line: ControlLine = { badge, text, help, address: seen.address ?? undefined };
  const now = direct(seen.path), r: ControlReport | null = seen.reported;
  if (now === null) return line;
  if (!r) return { ...line, note: "The device has not reported more. Clients from version 0.0.65 on do, and connect to the controller itself where they can." };
  const says = direct(r.path);
  if (says !== null && says !== now)
    return { ...line, note: "This is what the controller sees. The device's own report names another path." };
  const [why, fix] = !now && r.fallback ? fallbackText(r.fallback, c) : [];
  return { ...line, gateway: now ? undefined : r.gateway, rtt_us: r.rtt_us, since: r.since, why, fix };
}

/** Most addresses of one kind that the controller takes. */
const MOST = 2;
const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const ADDRESS = new RegExp("^" + OCTET + "(?:\\." + OCTET + "){3}:([1-9]\\d{0,4})$");

/** The addresses in a text field. Whether each is private or public, and safe to use, is for the controller to say. */
export function addressList(text: string): { list: string[]; problem?: string } {
  const list = text.split(/[,\s]+/).filter(Boolean);
  const bad = list.find((a) => !(Number(ADDRESS.exec(a)?.[1]) <= 65535));
  const twice = list.find((a, i) => list.indexOf(a) !== i);
  const problem = bad ? bad + " is not an IPv4 address with its port, such as 10.9.0.5:8443."
    : twice ? twice + " is listed twice."
    : list.length > MOST ? "Give at most " + MOST + " addresses of each kind."
    : undefined;
  return problem ? { list, problem } : { list };
}

/** Saved addresses and the router's that devices are not told, because the controller names only a few. */
export function dropped(c: Connectivity): string[] {
  const s: DirectAccess = c.settings, router = c.router_port?.state === "mapped" && c.router_port.addr ? [c.router_port.addr] : [];
  return c.withheld ? [] : [...s.private, ...s.public, ...router].filter((a, i, all) => all.indexOf(a) === i && !c.endpoints.some((e) => e.addr === a));
}

/** What someone made of the list `before`, applied to the list as it is now: another person's additions and removals stay. */
export const mergeList = (before: string[], mine: string[], now: string[]): string[] =>
  [...now.filter((a) => mine.includes(a) || !before.includes(a)), ...mine.filter((a) => !before.includes(a) && !now.includes(a))];
