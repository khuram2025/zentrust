import { useState } from "react";
import { api, Device, Group, Rule, User } from "../api";
import { Icon } from "../icons";
import { Search, useLoad } from "../ui";
import "./policy.css";

type Item = { key: string; title: string; kind: string; detail: string; icon: string };
type Network = { id: string; name: string };
export const exitNet = "net:0.0.0.0/0";

export function useObjects() {
  const networks = useLoad(() => api.get<Network[]>("/networks"));
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const groups = useLoad(() => api.get<Group[]>("/groups"));
  const users = useLoad(() => api.get<User[]>("/users"));
  const all = devices.data ?? [];
  const items: Item[] = [];
  const add = (key: string, title: string, kind: string, detail: string, icon: string) =>
    items.push({ key, title, kind, detail, icon });
  for (const n of networks.data ?? []) add("network:" + n.id, n.name, "Networks", n.id, "networks");
  for (const d of all.filter((d) => d.state === "approved"))
    add(
      "device:" + d.id,
      d.name,
      "Devices",
      d.ip + " · " + (d.quarantine ? "Quarantined" : d.online ? "Online" : "Offline"),
      "devices",
    );
  for (const g of groups.data ?? []) add("group:" + g.name, g.display_name || g.name, "Groups", g.name, "users");
  for (const u of users.data ?? [])
    if (!u.disabled) add("user:" + u.id, u.display_name || u.username, "Users", u.username, "account");
  for (const t of [...new Set(all.flatMap((d) => d.tags))].sort())
    if (/^[\w.-]{1,64}$/.test(t)) add("tag:" + t, t, "Tags", "Device tag", "rules");
  add("*", "All devices", "All devices", "Every matching device across networks", "topology");
  const lookup = new Map(items.map((i) => [i.key, i]));
  const routes = all
    .flatMap((d) =>
      [...new Set([...d.advertised_routes, ...d.approved_routes])].map((cidr) => {
        const state = !d.advertised_routes.includes(cidr)
          ? "Withdrawn"
          : !d.approved_routes.includes(cidr) || d.state !== "approved"
            ? "Pending"
            : d.quarantine
              ? "Quarantined"
              : d.online
                ? "Ready"
                : "Offline";
        return { d, cidr, state };
      }),
    )
    .sort(
      (a, b) =>
        a.cidr.localeCompare(b.cidr) ||
        Number(b.state === "Ready") - Number(a.state === "Ready") ||
        a.d.id.localeCompare(b.d.id),
    );
  return {
    items,
    lookup,
    routes,
    peers: all.filter((d) => d.state === "approved"),
    networks: networks.data ?? [],
    describe: (key: string) =>
      lookup.get(key)?.title ?? (key === exitNet ? "Internet exit" : key.replace(/^net:/, "")),
    errors: [devices, networks, groups, users]
      .map((x) => x.error)
      .filter(Boolean)
      .join(" · "),
    busy: [devices, networks, groups, users].some((x) => !x.error && !x.data),
    refresh: () => {
      devices.reload();
      networks.reload();
      groups.reload();
      users.reload();
    },
  };
}
export type Objects = ReturnType<typeof useObjects>;

function parse(ip: string) {
  const [address, bits, ...rest] = ip.split("/");
  const octets = address.split(".");
  if (
    rest.length ||
    octets.length !== 4 ||
    !octets.every((x) => /^(0|[1-9]\d{0,2})$/.test(x) && Number(x) <= 255) ||
    !/^(0|[1-9]|[12]\d|3[0-2])$/.test(bits ?? "")
  )
    return null;
  const start = octets.reduce((n, x) => n * 256 + Number(x), 0);
  const size = 2 ** (32 - Number(bits));
  return start % size === 0 ? { start, end: start + size - 1, size } : null;
}
export function validNet(cidr: string) {
  return !!parse(cidr);
}
export function coversRoute(request: string, advertised: string) {
  const a = parse(request),
    b = parse(advertised);
  return !!(a && b && (advertised !== "0.0.0.0/0" || request === advertised) && a.start <= b.end && b.start <= a.end);
}
// Keep destination lookup separate from rule compilation. A host can
// use an exit for public traffic only if the client selects that exit.
function lookupMatch(target: string, route: string) {
  if (coversRoute(target, route)) return true;
  const parsed = parse(target);
  if (route !== "0.0.0.0/0" || !parsed || parsed.size !== 1) return false;
  return ![
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
  ].some((net) => coversRoute(target, net));
}

function choose(list: string[], key: string, all: string) {
  if (list.includes(key)) return list.filter((k) => k !== key);
  if (key === all) return [key];
  return [...list.filter((k) => k !== all), key];
}

export function Chips({
  values,
  objects,
  remove,
}: {
  values: string[];
  objects: Objects;
  remove?: (k: string) => void;
}) {
  return (
    <div className="pf-chips">
      {values.map((k) => {
        const item = objects.lookup.get(k);
        return (
          <span key={k} title={item?.detail || k}>
            <Icon name={item?.icon || (k.startsWith("net:") ? "topology" : "rules")} size={15} />
            {objects.describe(k)}
            {remove && (
              <button type="button" aria-label={"Remove " + objects.describe(k)} onClick={() => remove(k)}>
                <Icon name="close" size={13} />
              </button>
            )}
          </span>
        );
      })}
    </div>
  );
}

export function ObjectField({
  label,
  values,
  change,
  objects,
  routed = false,
}: {
  label: string;
  values: string[];
  change: (v: string[]) => void;
  objects: Objects;
  routed?: boolean;
}) {
  const [open, show] = useState(false);
  const [q, query] = useState("");
  const [kind, filter] = useState("All");
  const options = routed
    ? [...new Set(objects.routes.map((r) => r.cidr))]
        .filter((r) => r !== "0.0.0.0/0")
        .map((cidr) => ({
          key: "net:" + cidr,
          title: cidr,
          icon: "topology",
          kind: "Subnets",
          detail: objects.routes
            .filter((r) => r.cidr === cidr)
            .map((r) => r.d.name + " · " + r.state)
            .join(", "),
        }))
    : objects.items;
  const kinds = ["All", ...new Set(options.map((i) => i.kind))];
  const matches = options.filter(
    (i) =>
      (kind === "All" || i.kind === kind) &&
      [i.title, i.detail, i.key].join(" ").toLowerCase().includes(q.trim().toLowerCase()),
  );
  const custom = q.trim();
  const key = routed ? "net:" + custom : custom;
  const customOK = routed ? validNet(custom) && key !== exitNet : /^(tag|group):[\w.-]{1,64}$/.test(custom);
  function pick(k: string) {
    change(choose(values, k, "*"));
    query("");
  }
  return (
    <div
      className="pf-picker"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          show(false);
          e.stopPropagation();
        }
      }}
    >
      <div className="pf-box">
        <Chips values={values} objects={objects} remove={(k) => pick(k)} />
        <button
          className="pf-add"
          type="button"
          aria-expanded={open}
          aria-label={"Select " + label.toLowerCase()}
          onClick={() => show(!open)}
        >
          {open
            ? "Done"
            : values.length
              ? "+ Add"
              : routed
                ? "+ Select or enter subnet"
                : "+ Select " + label.toLowerCase()}
        </button>
      </div>
      {values.length > 1 && <small>Matches any selected {label.toLowerCase()}.</small>}
      {open && (
        <div className="pf-options">
          <div className="pf-find">
            {!routed && (
              <select aria-label={label + " type"} value={kind} onChange={(e) => filter(e.target.value)}>
                {kinds.map((k) => (
                  <option key={k}>{k}</option>
                ))}
              </select>
            )}
            <input
              autoFocus
              type="search"
              aria-label={"Search " + label.toLowerCase()}
              placeholder={routed ? "Search or enter a CIDR, e.g. 10.20.0.0/16" : "Search by name, IP, ID or tag"}
              value={q}
              onChange={(e) => query(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  if (customOK) pick(key);
                  else if (matches.length === 1) pick(matches[0].key);
                }
              }}
            />
          </div>
          <div className="pf-scroll">
            {matches.map((i) => (
              <button key={i.key} type="button" aria-pressed={values.includes(i.key)} onClick={() => pick(i.key)}>
                <Icon name={i.icon} size={16} />
                <span>
                  {i.title}
                  <small>{i.detail}</small>
                </span>
                <small>{i.kind}</small>
                <b>{values.includes(i.key) ? "✓" : "+"}</b>
              </button>
            ))}
            {customOK && !options.some((i) => i.key === key) && (
              <button type="button" onClick={() => pick(key)}>
                + Add {custom}
              </button>
            )}
            {!matches.length && !customOK && (
              <p>
                {routed
                  ? custom
                    ? "Enter an aligned IPv4 subnet. For 0.0.0.0/0 select Internet exit."
                    : "No advertised subnets. Enter an IPv4 subnet above."
                  : "No matches. You can also enter tag:name or group:name."}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

const presets: Record<string, string> = {
  "tcp:443": "HTTPS",
  "tcp:80": "HTTP",
  "tcp:22": "SSH",
  "tcp:3389": "RDP",
  "udp:53": "DNS · UDP",
  "tcp:53": "DNS · TCP",
  icmp: "ICMP",
  any: "All services",
};
export const serviceName = (s: string) => presets[s] || s.toUpperCase();
export function Services({ values, change }: { values: string[]; change: (v: string[]) => void }) {
  const [custom, open] = useState(false),
    [protocol, proto] = useState("tcp"),
    [port, edit] = useState("");
  const [lo, hi = lo] = port.split("-").map(Number);
  const valid = /^\d{1,5}(-\d{1,5})?$/.test(port) && lo > 0 && hi >= lo && hi <= 65535;
  const add = () => {
    if (valid) {
      const key = protocol + ":" + lo + (hi !== lo ? "-" + hi : "");
      if (!values.includes(key)) change(choose(values, key, "any"));
      edit("");
      open(false);
    }
  };
  return (
    <div className="pf-services">
      <div className="pf-buttons">
        {[...new Set([...Object.keys(presets), ...values])].map((k) => (
          <button
            key={k}
            type="button"
            title={k}
            aria-pressed={values.includes(k)}
            onClick={() => change(choose(values, k, "any"))}
          >
            {values.includes(k) ? "✓ " : ""}
            {serviceName(k)}
          </button>
        ))}
        <button type="button" className="pf-add" aria-expanded={custom} onClick={() => open(!custom)}>
          + Custom
        </button>
      </div>
      {custom && (
        <div className="pf-find">
          <select aria-label="Protocol" value={protocol} onChange={(e) => proto(e.target.value)}>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <input
            autoFocus
            aria-label="Port or range"
            value={port}
            placeholder="443 or 8000-8100"
            onChange={(e) => edit(e.target.value.trim())}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                add();
              }
            }}
          />
          <button type="button" disabled={!valid} onClick={add}>
            Add
          </button>
        </div>
      )}
      {custom && port && !valid && <small role="alert">Use ports from 1 to 65535 in ascending order.</small>}
    </div>
  );
}

/** Mesh peers and gateway routes with an address lookup; lives in Settings beside the appliance routes. */
export function RoutingTable({ canEdit }: { canEdit: boolean }) {
  const objects = useObjects();
  const rules = useLoad(() => api.get<Rule[]>("/rules")).data ?? [];
  const [q, query] = useState("");
  const [ip, lookup] = useState("");
  const target = ip.trim() + (ip.includes("/") ? "" : "/32");
  const [kind, filter] = useState("");
  const peers = objects.peers
    .filter(
      (d) => kind !== "gateways" && [d.ip, d.name, d.os].join(" ").toLowerCase().includes(q.trim().toLowerCase()),
    )
    .filter((d) => !ip.trim() || coversRoute(target, d.ip + "/32"));
  const result = objects.routes
    .filter(
      (r) =>
        kind !== "peers" &&
        (!kind || kind === "gateways" || (kind === "exit" ? r.cidr === "0.0.0.0/0" : r.cidr !== "0.0.0.0/0")),
    )
    .filter(({ cidr, d, state }) => [cidr, d.name, state].join(" ").toLowerCase().includes(q.trim().toLowerCase()))
    .filter((r) => !ip.trim() || lookupMatch(target, r.cidr))
    .sort((a, b) => Number(b.cidr.split("/")[1]) - Number(a.cidr.split("/")[1]));
  return (
    <>
      <h2>Devices and gateway routes</h2>
      <div className="pf-tools">
        <Search value={q} onChange={query} label="Search routes or gateways" />
        <select value={kind} onChange={(e) => filter(e.target.value)} aria-label="Route type">
          <option value="">All destinations</option>
          <option value="peers">Mesh peers</option>
          <option value="gateways">All gateways</option>
          <option value="subnet">Routed subnets</option>
          <option value="exit">Internet exits</option>
        </select>
        <input
          value={ip}
          onChange={(e) => lookup(e.target.value)}
          aria-label="Route lookup"
          placeholder="Look up IP or CIDR"
        />
        <button className="ghost" onClick={objects.refresh}>
          Refresh
        </button>
      </div>
      <div className="pf-info">
        <span>
          {peers.length} mesh peers · {result.length} gateway routes
        </span>
        <span>
          Reachability depends on the firewall rules. <a href="/firewall-rules?tab=reach">Check effective access</a>
        </span>
      </div>
      {ip.trim() && !validNet(target) && <div className="error">Enter a valid IPv4 address or aligned subnet.</div>}
      <div className="pf-table pf-routes">
        <table>
          <thead>
            <tr>
              <th>Destination</th>
              <th>Peer or gateway</th>
              <th>Status</th>
              <th>Forwarding</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {peers.map((d) => (
              <tr key={d.id}>
                <td>
                  <b>{d.ip}/32</b>
                  <small>Mesh peer</small>
                </td>
                <td>
                  <a href={"/devices?device=" + d.id}>{d.name}</a>
                  <small>{d.os}</small>
                </td>
                <td>
                  <span className={"pf-state " + (d.quarantine ? "block" : d.online ? "good" : "")}>
                    {d.quarantine ? "Quarantined" : d.online ? "Online" : "Offline"}
                  </span>
                </td>
                <td>
                  Direct or relay<small>Client selects the path</small>
                </td>
                <td>{canEdit && <a href={"/firewall-rules?to=device:" + d.id}>Create rule</a>}</td>
              </tr>
            ))}
            {result.map(({ d, cidr, state }) => (
              <tr key={d.id + cidr}>
                <td>
                  <b>{cidr}</b>
                  <small>{cidr === "0.0.0.0/0" ? "Exit gateway" : "Routed subnet"}</small>
                </td>
                <td>
                  <a href={"/devices?device=" + d.id + "&tab=settings"}>{d.name}</a>
                  <small>{d.ip}</small>
                </td>
                <td>
                  <span className={"pf-state " + (state === "Ready" ? "good" : "")}>{state}</span>
                  {state === "Ready" && (
                    <small>
                      {objects.routes.find((r) => r.cidr === cidr && r.state === "Ready")?.d.id === d.id
                        ? "Preferred candidate"
                        : "Standby candidate"}
                    </small>
                  )}
                </td>
                <td>
                  {cidr === "0.0.0.0/0" ? "Client selects exit" : "Gateway selection"}
                  <small>
                    {
                      rules.filter(
                        (r) => r.enabled && r.dst.some((v) => v.startsWith("net:") && coversRoute(v.slice(4), cidr)),
                      ).length
                    }{" "}
                    enabled rules
                  </small>
                </td>
                <td>
                  {canEdit && (
                    <a href={"/firewall-rules?route=" + encodeURIComponent(cidr)}>Create rule</a>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!result.length && !peers.length && !objects.busy && (
        <div className="pf-empty">
          <Icon name="topology" size={26} />
          <h2>{objects.routes.length || ip || q ? "No matching routes" : "No gateway routes"}</h2>
          <p>
            {objects.routes.length
              ? "Try a different search or destination."
              : "Advertise a subnet from a gateway, then review it in device settings."}
          </p>
          <a href="/devices">View devices →</a>
        </div>
      )}
      <div className="pf-guide">
        <Icon name="topology" size={19} />
        <div>
          <strong>Routing through a gateway</strong>
          <small>
            Advertise a subnet on a Linux gateway, approve it in <a href="/devices">Devices</a>, then create a rule
            for that subnet. For an internet exit, approve 0.0.0.0/0 and select the gateway on the client.
          </small>
        </div>
      </div>
    </>
  );
}
