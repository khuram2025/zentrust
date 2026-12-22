import { Icon } from "../icons";
import { api, Device, Me } from "../api";
import { Attention } from "../attention";
import { useLive } from "../live";
import { Err, Page, useLoad } from "../ui";
import { attention, compliant } from "./Devices";
import { History } from "./OverviewHistory";
import { Updated, useSecurity } from "./security";

interface Ov {
  version: string;
  devices: Record<string, number>;
  online: number;
  users: number;
  rules: number;
  pin: string;
  map_key: string;
  device_url: string;
  edges: string[];
  overlay_net: string;
}

/** The first page: what needs someone, how many devices are well, and how each network does. */
export default function Overview({ me }: { me: Me }) {
  const { data, error } = useLoad(() => api.get<Ov>("/overview"));
  const list = useLoad(() => api.get<Device[]>("/devices"));
  useLive(["device_online", "device_offline", "approval_pending", "health_changed", "policy_changed"], list.reload);
  const security = useSecurity();
  const approved = security.devices.filter((n) => n.state === "approved");
  const networks = [...new Set(approved.flatMap((n) => Object.keys(n.networks || {})))];
  const devices = (list.data ?? []).filter((d) => d.state !== "revoked");
  const count = (is: (d: Device) => boolean) => devices.filter(is).length;
  // with no checks applying to any device, "0 compliant" would read as a failure
  const unchecked = approved.every((n) => !n.health.length);
  const cards: [string, string, string, number | string, string][] = [
    ["Devices", "devices", "/devices?state=approved,pending", devices.length, count((d) => d.online) + " online · " + count((d) => d.state === "pending") + " waiting for approval"],
    ["Compliant", "posture", "/devices?health=compliant", unchecked ? "—" : count(compliant), unchecked ? "No health checks configured" : approved.filter((n) => !n.health.length).length + " without checks"],
    ["Quarantined", "lock", "/devices?health=quarantined", count((d) => !!d.quarantine), "Cut off until released"],
    ["Alerts", "audit", "/devices?health=attention", count(attention), "Devices needing attention"],
  ];
  return <Page title="Overview" description="What needs attention, and how your devices and networks are doing." actions={<Updated time={security.data?.at} />}>
    <Err msg={error || list.error || security.error} />
    <div className="stack">
      <Attention me={me} />
      {list.data && security.data && <>
        <div className="figures">{cards.map(([title, icon, href, n, info]) => <a key={title} href={href}>
          <div><Icon name={icon} size={18} />{title}</div><strong>{n}</strong><span>{info}</span></a>)}</div>
        <section className="card">
          <div className="line"><h2>Network health</h2><a href="/policy?tab=test">Who can reach whom</a></div>
          {[...networks, ""].map((id) => {
            const nodes = approved.filter((n) => id ? n.networks?.[id] : !Object.keys(n.networks || {}).length);
            if (!nodes.length) return null;
            const up = nodes.filter((n) => n.online).length;
            const isolated = nodes.filter((n) => n.quarantine).length;
            return <div className="net-health" key={id}>
              {id ? <a href={"/networks?id=" + id}>{nodes[0].networks?.[id]}</a> : <strong>In no network</strong>}
              <span>{up} / {nodes.length} online</span>
              <progress aria-label="Online members" max={nodes.length} value={up} />
              <span>{isolated} quarantined</span>
              <span>{nodes.filter((n) => Object.keys(n.peers || {}).length).length} with peer access</span>
            </div>;
          })}
          {!approved.length && <p>No approved devices yet.</p>}
        </section>
        <History />
      </>}
    </div>
    {data && <details className="card"><summary>Controller and enrollment · {data.version} · {data.users} {data.users===1?"user":"users"} · {data.rules} active {data.rules===1?"rule":"rules"}</summary>
          <h2>Enrolling devices</h2>
          <p className="muted">On Windows, install Windows Connect and enter a network ID or invitation; the <a href="/my-devices">My devices</a> page has the download. Linux devices need the controller address and its key pin:</p>
          <dl className="facts">
            <dt>Controller</dt><dd><code>{data.device_url}</code></dd>
            <dt>Pin</dt><dd><code className="copy">{data.pin}</code></dd>
            <dt>Linux server</dt><dd><code>zt-node enrol --controller {data.device_url} --pin {data.pin} --setup-key KEY</code></dd>
            <dt>Linux laptop</dt><dd><code>zt-node enrol --controller {data.device_url} --pin {data.pin} --user USERNAME</code></dd>
          </dl>
          <h2>Controller</h2>
          <dl className="facts">
            <dt>Version</dt><dd>{data.version}</dd>
            <dt>Network IP range</dt><dd>{data.overlay_net}</dd>
            <dt>Relays</dt><dd>{data.edges.join(", ")}</dd>
            <dt>Map signing key</dt><dd><code>{data.map_key}</code></dd>
          </dl>
    </details>}
  </Page>;
}
