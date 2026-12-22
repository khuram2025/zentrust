// Subnet and exit routes in one place: which gateway carries each (primary) and which stand by, their
// priority and scope, hold-down, approvals; a network's routes; and the routes one device receives.
import { useState } from "react";
import { api, EffectiveRoute, NetworkRoute, RouteApproval, RouteView } from "../api";
import { Badge, confirmAction, Empty, Err, Page, Table, Toolbar, useLoad } from "../ui";
import { useLive } from "../live";
import { useParams } from "./security";
import { ROUTE_APPROVAL, ROUTE_LIVE, ROUTE_MODE } from "../words";

type Net = { id: string; name: string };
const RANK: Record<string, number> = { active: 0, standby: 1, held: 2, offline: 3, paused: 4, gateway_unavailable: 5, not_approved: 6, withdrawn: 7, draft: 8 };

/** Routes grouped by destination, the primary gateway first, then the ones standing by. */
function ranked<T extends RouteView>(routes: T[]): T[] {
  return [...routes].sort((a, b) => a.destination.localeCompare(b.destination, undefined, { numeric: true })
    || (RANK[a.live] ?? 9) - (RANK[b.live] ?? 9) || a.priority - b.priority || a.gateway_name.localeCompare(b.gateway_name));
}

function State({ r }: { r: RouteView }) {
  const [kind, text] = ROUTE_LIVE[r.live] ?? ["", r.live];
  // a route that forwards but that no rule names carries nothing
  if (!r.ruled && (r.live === "active" || r.live === "standby"))
    return <><Badge kind="pending">No rule allows it</Badge><div className="muted small">{text} gateway, ready. <a href={"/policy?route=" + encodeURIComponent(r.destination)}>Create a rule</a></div></>;
  return <><Badge kind={kind}>{text}</Badge>{r.reason && <div className="muted small">{r.reason}</div>}</>;
}

/** Priority and scope of one gateway's route; only the field that changed is sent, so the other keeps its value. */
function RouteSettings({ r, nets, canEdit, saved, setErr }: {
  r: RouteView; nets: Net[]; canEdit: boolean; saved: (message: string) => void; setErr: (e: string | null) => void;
}) {
  const [priority, setPriority] = useState(String(r.priority));
  const [network, setNetwork] = useState(r.network ?? "");
  const [busy, setBusy] = useState(false);
  const device = r.managed_in === "device";
  const newPriority = priority !== String(r.priority);
  const newScope = device && network !== (r.network ?? "");
  const changed = newPriority || newScope;
  const bad = !/^\d{1,4}$/.test(priority) || Number(priority) > 1000;
  if (!canEdit || r.approval === "draft")
    return <>{r.priority}{!r.priority_set && <span className="muted small"> default</span>}</>;
  return (
    <form className="inline-form" aria-label={"Settings of " + r.destination + " on " + r.gateway_name} onSubmit={async (e) => {
      e.preventDefault();
      if (!changed || bad || busy) return;
      setBusy(true);
      setErr(null);
      try {
        await api.put("/routes/settings", {
          gateway: r.gateway, prefix: r.destination,
          ...(newPriority ? { priority: Number(priority) } : {}),
          ...(newScope ? { network: network || null } : {}),
        });
        saved("Route settings saved. Devices get the change with their next map.");
      } catch (x) {
        setErr((x as Error).message);
      } finally {
        setBusy(false);
      }
    }}>
      <input type="number" min={0} max={1000} aria-label={"Priority of " + r.destination + " on " + r.gateway_name} value={priority} onChange={(e) => setPriority(e.target.value)} />
      {device && <select aria-label={"Scope of " + r.destination + " on " + r.gateway_name} value={network} onChange={(e) => setNetwork(e.target.value)}>
        <option value="">All networks</option>
        {nets.map((n) => <option key={n.id} value={n.id}>{n.name} only</option>)}
      </select>}
      {changed && <button disabled={bad || busy}>Save</button>}
    </form>
  );
}

/** Routing page: route approvals, then every route with its gateways ranked. */
export function RouteList({ canEdit }: { canEdit: boolean }) {
  const routes = useLoad(() => api.get<{ routes: RouteView[]; default_priority: number }>("/routes"));
  const approvals = useLoad(() => api.get<{ items: RouteApproval[] }>("/route-approvals"));
  const nets = useLoad(() => api.get<Net[]>("/networks"));
  const { params, change } = useParams();
  const network = params.get("network") ?? "";
  const [q, query] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [notice, say] = useState("");
  const refresh = () => { routes.reload(); approvals.reload(); };
  useLive(["policy_changed", "device_online", "device_offline", "approval_pending"], refresh);
  const done = (message: string) => { say(message); refresh(); };
  const decide = async (a: RouteApproval, approve: boolean) => {
    setErr(null);
    say("");
    if (!approve && !(await confirmAction({ title: "Decline " + a.destination + " from " + a.gateway_name + "?",
      body: "The route leaves the approvals list. The gateway keeps offering it; approving it later is still possible.", action: "Decline route", danger: true }))) return;
    try {
      await api.post("/route-approvals/" + (approve ? "approve" : "reject"), { gateway: a.gateway, prefix: a.destination });
      done(approve ? "Route approved." : "Route declined.");
    } catch (x) {
      setErr((x as Error).message);
    }
  };
  const shown = ranked((routes.data?.routes ?? []).filter((r) =>
    (!network || r.network === network || r.scope === "global")
    && [r.destination, r.gateway_name, r.network_name ?? ""].join(" ").toLowerCase().includes(q.trim().toLowerCase())));
  const items = approvals.data?.items ?? [];
  return (
    <Page title="Routes" description="Every subnet and exit route: the gateway that carries it, the ones standing by, and approvals."
      actions={<button className="ghost" onClick={refresh}>Refresh</button>}>
      <Err msg={routes.error || approvals.error || err} />
      {notice && <div className="ok" role="status">{notice}</div>}
      {items.length > 0 && <section className="sec-box" aria-label="Routes waiting for approval">
        <h2>Waiting for approval · {items.length}</h2>
        <Table>
          <thead><tr><th>Route</th><th>Gateway</th><th>Scope</th><th>Managed on</th>{canEdit && <th />}</tr></thead>
          <tbody>{items.map((a) => (
            <tr key={a.id}>
              <td><strong>{a.destination}</strong>{a.blocked && <div className="error small">{a.blocked}</div>}</td>
              <td><a href={"/devices?device=" + a.gateway + "&tab=settings"}>{a.gateway_name}</a> {a.gateway_online ? "" : <span className="muted">· offline</span>}</td>
              <td>{a.network_name ? a.network_name + " only" : "All networks"}</td>
              <td>{a.managed_in === "appliance" ? "Appliance" : "Device"}</td>
              {canEdit && <td className="row-actions">
                <button disabled={!!a.blocked} onClick={() => decide(a, true)}>Approve</button>
                <button className="ghost" onClick={() => decide(a, false)}>Decline</button>
              </td>}
            </tr>
          ))}</tbody>
        </Table>
      </section>}
      <Toolbar>
        <input type="search" aria-label="Search routes" placeholder="Search routes or gateways" value={q} onChange={(e) => query(e.target.value)} />
        <select aria-label="Filter network" value={network} onChange={(e) => change({ network: e.target.value }, true)}>
          <option value="">All networks</option>
          {nets.data?.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
        </select>
      </Toolbar>
      <p className="caveat">Among gateways that are connected and not held down, a network's own route wins over a global one, then the lowest priority number. Default priority {routes.data?.default_priority ?? 100}.</p>
      {routes.data && (shown.length ? (
        <Table>
          <thead><tr><th>Destination</th><th>Gateway</th><th>State</th><th>Priority and scope</th><th>Approval</th><th>Mode</th></tr></thead>
          <tbody>{shown.map((r, i) => (
            <tr key={r.id}>
              <td>{(i === 0 || shown[i - 1].destination !== r.destination) && <strong>{r.destination}</strong>}
                {r.kind === "exit" && <span className="muted small"> internet exit</span>}</td>
              <td><a href={"/devices?device=" + r.gateway + "&tab=access"}>{r.gateway_name}</a></td>
              <td><State r={r} /></td>
              <td><RouteSettings key={r.id + r.priority + r.network} r={r} nets={nets.data ?? []} canEdit={canEdit} saved={done} setErr={setErr} />
                {r.managed_in === "appliance" && <div className="muted small">{r.network_name ? r.network_name + " only" : "All networks"} · set on the appliance</div>}</td>
              <td>{ROUTE_APPROVAL[r.approval]}</td>
              <td>{r.mode ? <span title={ROUTE_MODE[r.mode]?.[1]}>{ROUTE_MODE[r.mode]?.[0] ?? r.mode}</span> : <span className="muted">-</span>}</td>
            </tr>
          ))}</tbody>
        </Table>
      ) : (
        <Empty title={q || network ? "No route matches" : "No routes yet"}>
          A route appears when a gateway offers a subnet or the internet. Approve it, then a firewall rule decides who may use it.
        </Empty>
      ))}
    </Page>
  );
}

const RELATION: Record<NetworkRoute["relation"], string> = { own: "This network", inherited: "All networks", overridden: "Replaced by this network's route" };

/** Network, Routing: the routes this network's members see. */
export function NetworkRoutes({ id }: { id: string }) {
  const routes = useLoad(() => api.get<{ routes: NetworkRoute[] }>("/networks/" + id + "/routes"), [id]);
  useLive(["policy_changed", "device_online", "device_offline"], routes.reload);
  const list = ranked(routes.data?.routes ?? []);
  return (
    <Page title="Routes" description="Routes members of this network see: its own, and those for all networks." actions={<a href={"/routing?network=" + id}>Manage routes</a>}>
      <Err msg={routes.error} />
      {routes.data && (list.length ? (
        <Table>
          <thead><tr><th>Destination</th><th>Gateway</th><th>State</th><th>Applies from</th><th className="num">Priority</th><th>Approval</th></tr></thead>
          <tbody>{list.map((r) => (
            <tr key={r.id}>
              <td><strong>{r.destination}</strong>{r.kind === "exit" && <span className="muted small"> internet exit</span>}</td>
              <td><a href={"/devices?device=" + r.gateway + "&tab=access"}>{r.gateway_name}</a></td>
              <td><State r={r} /></td>
              <td>{RELATION[r.relation]}</td>
              <td className="num">{r.priority}</td>
              <td>{ROUTE_APPROVAL[r.approval]}</td>
            </tr>
          ))}</tbody>
        </Table>
      ) : <Empty title="No routes for this network">Members reach each other directly. A route appears when a gateway offers a subnet.</Empty>)}
    </Page>
  );
}

const EFFECTIVE: Record<EffectiveRoute["status"], [string, string]> = {
  granted: ["approved", "Can use"], no_rule: ["pending", "No rule allows it"], no_gateway: ["revoked", "No gateway"], self: ["sel", "This device is the gateway"],
};

/** Device detail: the routes this device receives, through which gateway, and why. */
export function EffectiveRoutes({ id }: { id: string }) {
  const data = useLoad(() => api.get<{ routes: EffectiveRoute[] }>("/devices/" + id + "/effective-routes"), [id]);
  useLive(["policy_changed"], data.reload);
  return (
    <>
      <h2>Routes</h2>
      <Err msg={data.error} />
      {data.data && (data.data.routes.length ? (
        <Table>
          <thead><tr><th>Destination</th><th>Status</th><th>Gateway</th><th>Allowed by</th><th>Other gateways</th></tr></thead>
          <tbody>{data.data.routes.map((r) => (
            <tr key={r.destination}>
              <td><strong>{r.destination}</strong></td>
              <td><Badge kind={EFFECTIVE[r.status][0]}>{EFFECTIVE[r.status][1]}</Badge></td>
              <td>{r.gateway_name ? <><a href={"/devices?device=" + r.gateway + "&tab=access"}>{r.gateway_name}</a><div className="muted small">{r.why_gateway}</div></> : <span className="muted">{r.reason}</span>}</td>
              <td>{r.rules?.map((x) => <div key={x.id}><a href={"/policy?edit=" + x.id}>{x.name}</a></div>)}</td>
              <td>{r.candidates.filter((c) => !c.chosen).map((c) => <div key={c.gateway}>{c.name}: <span className="muted">{c.reason}</span></div>)}</td>
            </tr>
          ))}</tbody>
        </Table>
      ) : <p className="muted">No gateway offers a route this device could use.</p>)}
    </>
  );
}
