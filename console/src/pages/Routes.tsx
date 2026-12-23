import { RecordTable } from "../recordTable";
// Subnet and exit routes in one place: which gateway carries each (primary) and which stand by, why, and the rules
// that allow it; what each gateway checks behind the route, approvals, and the appliance's own routes; the same for one network, with what it
// inherits; the gateways themselves; and the routes one device receives.
import { useEffect, useRef, useState } from "react";
import { api, Device, EffectiveRoute, NetworkRoute, RouteApproval, RouteCheck, RouteView, when } from "../api";
import { Badge, confirmAction, Empty, Err, isPending, Page, PendingNote, RowMenu, Toolbar, useLoad } from "../ui";
import { useLive } from "../live";
import { DataTable } from "../table";
import { useParams } from "./security";
import { lookupMatch, validNet } from "./PolicyObjects";
import { GatewayState, Route, routePorts, useGateway } from "./Gateway";
import RouteEditor, { connected, type Edit } from "./ClientRouteEditor";
import { ROUTE_APPROVAL, ROUTE_LIVE, ROUTE_MODE } from "../words";

type Net = { id: string; name: string };
const RANK: Record<string, number> = { active: 0, standby: 1, held: 2, unreachable: 2.5, offline: 3, paused: 4, gateway_unavailable: 5, not_approved: 6, withdrawn: 7, draft: 8 };
const waiting = (r: RouteView) => r.approval === "pending" && r.advertised;

/** Routes grouped by destination, the primary gateway first, then the ones standing by. */
function ranked<T extends RouteView>(routes: T[]): T[] {
  return [...routes].sort((a, b) => a.destination.localeCompare(b.destination, undefined, { numeric: true })
    || (RANK[a.live] ?? 9) - (RANK[b.live] ?? 9) || a.priority - b.priority || a.gateway_name.localeCompare(b.gateway_name));
}

/** One state per route: its approval while that is open, then whether it carries traffic. */
function State({ r }: { r: RouteView }) {
  if (r.approval === "pending" || r.approval === "rejected")
    return <><Badge kind="pending">{ROUTE_APPROVAL[r.approval]}</Badge>{r.reason && <div className="muted small">{r.reason}</div>}</>;
  const [kind, text] = ROUTE_LIVE[r.live] ?? ["", r.live];
  return <><Badge kind={kind}>{text}</Badge>{r.reason && <div className="muted small">{r.reason}</div>}<Checked r={r} /></>;
}

const targetText = (c: RouteCheck) => c.address + (c.port ? " port " + c.port : "");

/** What the gateway's check of a target behind the route says, unless the state above already does. */
function Checked({ r }: { r: RouteView }) {
  const c = r.check;
  if (!c || r.live === "unreachable" || !r.gateway_online) return null;
  const at = targetText(c);
  return <div className={(c.state === "failing" ? "bad" : "muted") + " small"} title={c.since ? "Since " + when(c.since) : undefined}>
    {c.state === "ok" ? at + " answers" + (c.rtt_ms != null ? " in " + (c.rtt_ms || "under 1") + " ms" : "")
      : c.state === "failing" ? at + " does not answer" + (c.detail ? ": " + c.detail : "")
      : c.state === "silent" ? "The gateway does not check " + at + ". Update its client."
      : "Waiting for the first check of " + at}</div>;
}

/** The rules that let anyone use the route; without one it carries nothing. */
function AllowedBy({ r }: { r: RouteView }) {
  if (r.approval === "draft") return null;
  if (r.rules.length) return <>{r.rules.slice(0, 3).map((x) => <div key={x.id}><a href={"/policy?edit=" + x.id}>{x.name}</a></div>)}
    {r.rules.length > 3 && <div className="muted small">and {r.rules.length - 3} more</div>}</>;
  return <><span className={r.approval === "approved" ? "warn-text" : "muted"}>No rule yet</span>
    <div className="small"><a href={"/policy?route=" + encodeURIComponent(r.destination) + (r.network ? "&network=" + r.network : "")}>Create a rule</a></div></>;
}

/** Sets what a gateway checks behind one of its routes. */
function CheckDialog({ r, close, saved }: { r: RouteView; close: () => void; saved: (message: string) => void }) {
  const box = useRef<HTMLDialogElement>(null);
  useEffect(() => { const d = box.current!; d.showModal(); return () => d.close(); }, []);
  const [address, setAddress] = useState(r.check?.address ?? "");
  const [how, setHow] = useState(r.check?.port ? "tcp" : "ping");
  const [port, setPort] = useState(String(r.check?.port ?? 443));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const inside = validNet(address.trim() + "/32") && lookupMatch(address.trim() + "/32", r.destination);
  const problem = !address.trim() ? "" : !inside ? (r.kind === "exit" ? "Enter an IPv4 address." : "Enter an address inside " + r.destination + ".")
    : how === "tcp" && !(/^\d{1,5}$/.test(port) && +port >= 1 && +port <= 65535) ? "Ports are 1 to 65535." : "";
  const save = async (check: { address: string; port: number | null } | null) => {
    setBusy(true); setErr("");
    try {
      const result = await api.put("/routes/settings", { gateway: r.gateway, prefix: r.destination, check });
      saved(isPending(result) ? "Waiting for review in Policy → Pending changes." : check ? "The gateway starts checking within a few seconds." : "The check was removed.");
      close();
    } catch (e) { setErr((e as Error).message); setBusy(false); }
  };
  return (
    <dialog ref={box} className="modal" aria-labelledby="check-title" onCancel={(e) => { e.preventDefault(); if (!busy) close(); }}>
      <form onSubmit={(e) => { e.preventDefault(); if (address.trim() && !problem && !busy) save({ address: address.trim(), port: how === "tcp" ? Number(port) : null }); }}>
        <h2 id="check-title">Check a target behind {r.gateway_name}</h2>
        <p>{r.gateway_name} checks this address every 10 seconds. When it stops answering, another gateway of {r.kind === "exit" ? "the internet exit" : r.destination} takes over in about half a minute, and hands back once it answers again.</p>
        <label>Address<input autoFocus placeholder={r.kind === "exit" ? "A public address" : "Always on, inside " + r.destination} value={address} onChange={(e) => setAddress(e.target.value)} /></label>
        <div className="inline-form">
          <label>Check with<select value={how} onChange={(e) => setHow(e.target.value)}><option value="ping">Ping</option><option value="tcp">TCP connection</option></select></label>
          {how === "tcp" && <label>Port<input type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} /></label>}
        </div>
        <p className="muted small">Use the router or a server on that network, not the gateway's own address.</p>
        <Err msg={err || problem || null} />
        <div className="row">
          <button type="button" className="ghost" disabled={busy} onClick={close}>Cancel</button>
          {r.check && <button type="button" className="ghost" disabled={busy} onClick={() => save(null)}>Stop checking</button>}
          <button disabled={!address.trim() || !!problem || busy}>Save check</button>
        </div>
      </form>
    </dialog>
  );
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
        const result = await api.put("/routes/settings", {
          gateway: r.gateway, prefix: r.destination,
          ...(newPriority ? { priority: Number(priority) } : {}),
          ...(newScope ? { network: network || null } : {}),
        });
        if (isPending(result)) {
          setPriority(String(r.priority));
          setNetwork(r.network ?? "");
        }
        saved(isPending(result) ? "Waiting for review in Policy → Pending changes." : "Route settings saved. Devices get the change with their next map.");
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

/** Why the appliance cannot take a new route now, or nothing. */
function obstacle(gw: GatewayState): string {
  const { g } = gw;
  if (!g) return "";
  if (!g.interfaces.some((n) => n.primary)) return "The management interface was not detected. Check the appliance console.";
  if (gw.stale) return "The interface list is out of date. Waiting for the next scan.";
  if (gw.data?.managed?.trial) return "Finish the management address test under Interfaces first.";
  if (!routePorts(g).length) return "No port can carry a new route. Connect and enable a spare Ethernet port with a private IPv4 address; the management port is protected.";
  return "";
}

/** The appliance's installed IPv4 routes, for troubleshooting. */
function KernelTable({ gw, publish, edit }: { gw: GatewayState; publish: (port: string) => void; edit: (r: Route) => void }) {
  const { g } = gw;
  if (!g) return <p className="muted">{gw.error || "This controller has no appliance gateway to show."}</p>;
  const ports = routePorts(g), blocked = gw.locked || !!obstacle(gw);
  return <>
    <h2>Appliance IPv4 table</h2>
    <p className="caveat">Every route installed on the appliance, scanned {new Date(g.time * 1000).toLocaleTimeString()}. System and DHCP entries follow the interface settings.</p>
    <RecordTable id="kernel-routes" label="Appliance routing table">
      <thead><tr>{["Destination", "Next hop", "Interface", "Table", "Source", "Metric", ""].map((h) => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>{g.table.map((r, i) => {
        const port = ports.find((n) => n.name === r.interface && connected(n) === r.prefix);
        const saved = g.config.routes.find((n) => n.interface === r.interface && n.prefix === r.prefix);
        return (
          <tr key={i}>
            <td>{r.prefix}</td><td>{r.via || "On link"}</td><td>{r.interface}</td><td>{r.scope}</td><td>{r.source}</td><td>{r.metric}</td>
            <td className="row-actions">{saved ? <button className="ghost" disabled={gw.locked} onClick={() => edit(saved)}>Edit route</button>
              : port ? <button className="ghost" disabled={blocked} onClick={() => publish(port.name)}>Publish subnet</button>
              : <a href="/system?section=interfaces">Interface settings</a>}</td>
          </tr>
        );
      })}</tbody>
    </RecordTable>
    {g.truncated && <p className="caveat">Showing the first 128 installed routes.</p>}
  </>;
}

const RELATION: Record<NetworkRoute["relation"], [string, string]> = {
  own: ["This network", "Set for this network only."],
  inherited: ["All networks", "Set for all networks; a change here reaches every one of them."],
  overridden: ["Replaced here", "A route of this network's own to the same destination is used instead."],
};

/**
 * Every route with its gateways ranked, one row per gateway, whatever manages it. `fixed` is the one network it is
 * for: its own routes and those it takes over from all networks. `exits` is the internet routes alone.
 */
export function RoutesPage({ canEdit, owner, fixed, exits = false }: { canEdit: boolean; owner: boolean; fixed?: string; exits?: boolean }) {
  const routes = useLoad(() => api.get<{ routes: (RouteView & Partial<NetworkRoute>)[]; default_priority?: number }>(fixed ? "/networks/" + fixed + "/routes" : "/routes"), [fixed]);
  const approvals = useLoad(() => api.get<{ items: RouteApproval[] }>("/route-approvals"));
  const nets = useLoad(() => api.get<Net[]>("/networks"));
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const gw = useGateway(owner);
  const { g } = gw;
  const { params, change } = useParams();
  const network = fixed ?? params.get("network") ?? "", technical = !fixed && !exits && params.get("view") === "technical";
  const q = params.get("q") ?? "";
  const query = (q: string) => change({ q }, true);
  const [err, setErr] = useState<string | null>(null);
  const [notice, say] = useState("");
  const [pending, setPending] = useState(false);
  const [editing, edit] = useState<Edit>();
  const [checking, check] = useState<RouteView>();
  const refresh = () => { routes.reload(); approvals.reload(); };
  useLive(["policy_changed", "device_online", "device_offline", "approval_pending", "route_changed"], () => { refresh(); devices.reload(); });
  // the appliance took a new configuration, here or in another window
  useEffect(() => { if (g?.revision) refresh(); }, [g?.revision, g?.state]);
  const done = (message: string) => { say(message); refresh(); };
  const run = async (f: () => Promise<unknown>, message: string) => {
    setErr(null); say(""); setPending(false);
    try {
      const wait = isPending(await f());
      setPending(wait);
      done(wait ? "" : message);
    } catch (x) { setErr((x as Error).message); }
  };

  const all = routes.data?.routes ?? [];
  const approve = (r: RouteView) => run(() => api.post("/route-approvals/approve", { gateway: r.gateway, prefix: r.destination }), "Route approved.");
  const decline = async (r: RouteView) => {
    if (await confirmAction({ title: "Decline " + r.destination + " from " + r.gateway_name + "?",
      body: "The route stays in the list as declined. The gateway keeps offering it; approving it later is still possible.", action: "Decline route", danger: true }))
      run(() => api.post("/route-approvals/reject", { gateway: r.gateway, prefix: r.destination }), "Route declined.");
  };
  const withdraw = async (gateway: string, prefix: string) => {
    if (await confirmAction({ title: "Withdraw " + prefix + "?", body: "Devices lose this route through the gateway at once" + (all.some((r) => r.gateway === gateway && r.destination === prefix && r.scope === "global") ? ", in every network" : "") + ". Firewall rules are kept.", action: "Withdraw route", danger: true }))
      run(async () => {
        // A network view omits approvals in other networks. Preserve those.
        const d = (await api.get<Device[]>("/devices")).find((device) => device.id === gateway);
        if (!d) throw new Error("Gateway unavailable. Refresh and try again.");
        return api.put("/devices/" + gateway + "/routes", { approved: d.approved_routes.filter((p) => p !== prefix) });
      }, "Route approval withdrawn.");
  };

  // the appliance's own routes are edited here; a route from Interfaces arrives as ?port=
  const why = obstacle(gw);
  const ports = routePorts(g);
  const open = (mode: Edit["mode"], original?: Route, port = ports[0], draftIndex?: number) => {
    if (!g || (!original && !port)) return;
    edit({ mode, original, draftIndex, revision: g.revision,
      initial: original ?? { interface: port.name, prefix: connected(port), via: "", mode: "routed", network: network || undefined } });
    gw.notify(""); say("");
  };
  const asked = ports.find((n) => n.name === params.get("port"));
  const editor: Edit | undefined = editing ?? (asked && g && !why ? { mode: "create", revision: g.revision,
    initial: { interface: asked.name, prefix: connected(asked), via: "", mode: "routed", network: network || undefined } } : undefined);
  const close = (fields: Record<string, string> = {}) => {
    edit(undefined); gw.notify("");
    if (params.has("port") || Object.keys(fields).length) change({ port: "", ...fields }, true);
  };

  // an address in the search box asks which routes carry it
  const text = q.trim(), target = text + (text.includes("/") ? "" : "/32");
  const lookup = /^[\d.]+(\/\d+)?$/.test(text) && validNet(target);
  const peer = lookup && devices.data?.find((d) => d.state === "approved" && d.ip + "/32" === target);
  const size = (r: RouteView) => Number(r.destination.split("/")[1]);
  // an address may leave through an exit, so looking one up covers both kinds
  const kind = (r: RouteView) => fixed || lookup || (r.kind === "exit") === exits;
  const found = ranked(all.filter((r) => kind(r) && (!network || fixed || r.network === network || r.scope === "global") && (lookup ? lookupMatch(target, r.destination)
    : [r.destination, r.kind === "exit" ? "internet exit" : "", r.gateway_name, r.network_name ?? ""].join(" ").toLowerCase().includes(text.toLowerCase()))));
  // what waits for a decision comes first; a lookup lists the most specific route first
  const shown = lookup ? found.sort((a, b) => size(b) - size(a)) : [...found.filter(waiting), ...found.filter((r) => !waiting(r))];
  const blockedBy = (r: RouteView) => approvals.data?.items.find((a) => a.gateway === r.gateway && a.destination === r.destination)?.blocked;

  return (
    <Page title={exits ? "Exit nodes" : "Routes"} description={exits ? "Gateways that carry internet traffic for devices that choose one." : "Subnets reached through a gateway: which one carries each, the ones standing by, and approvals."}
      actions={g?.standalone && !technical && !exits && <button disabled={gw.locked || !!why || !!editor} title={why || undefined} onClick={() => open("create")}>Add route</button>}>
      <Err msg={routes.error || approvals.error || err || (owner && gw.error) || null} />
      <PendingNote show={pending} />
      {(gw.busy || notice || gw.note) && <div className="ok" role="status">{gw.busy ? "Applying changes on the appliance…" : notice || gw.note}</div>}
      {g?.standalone && why && <p className="caveat" role="note">{why} <a href="/system?section=interfaces">Interfaces</a></p>}
      {g && !g.standalone && <p className="caveat" role="note">Transit routes of a high-availability pair are set on the <a href="/system">Appliance page</a>.</p>}
      {editor && g && <RouteEditor edit={editor} g={g} ports={ports} networks={gw.networks} locked={gw.locked || !!gw.data?.managed?.trial}
        busy={gw.busy} approved={gw.device?.approved_routes ?? []} message={gw.error || gw.note} close={() => close()}
        withdraw={(prefix) => g.device && withdraw(g.device, prefix)}
        submit={async (config, summary, scope, draftOnly) => {
          const deleting = editor.mode === "delete";
          if (!(await gw.save(config, summary, draftOnly))) return;
          close(scope && network && scope !== network ? { network: scope } : {});
          done(draftOnly ? (deleting ? "Draft deleted." : "Draft saved. No live routes changed.") : deleting ? "Route deleted. Firewall rules were kept." : "Route saved. Approve it once the gateway offers it, then review the firewall rules.");
        }} />}
      {checking && <CheckDialog r={checking} close={() => check(undefined)} saved={done} />}
      {technical ? <>
        <p><a href={"/routing" + (network ? "?network=" + network : "")}>All routes</a></p>
        <KernelTable gw={gw} edit={(r) => open("edit", r)} publish={(name) => open("create", undefined, ports.find((n) => n.name === name))} />
      </> : <>
        <Toolbar>
          <input type="search" aria-label="Search routes" placeholder="Search routes or gateways, or look up an address" value={q} onChange={(e) => query(e.target.value)} />
          {!fixed && <select aria-label="Filter network" value={network} onChange={(e) => change({ network: e.target.value }, true)}>
            <option value="">All networks</option>
            {nets.data?.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
          </select>}
        </Toolbar>
        {lookup && <p className="caveat" role="status">{peer ? <>{text} is the device <a href={"/devices?device=" + peer.id}>{peer.name}</a>, reached directly over the mesh.</>
          : shown.length ? "Routes that cover " + text + ", most specific first." : "No route covers " + text + "."}
          {!text.includes("/") && <> <a href={"/routing?tab=path&address=" + text}>Test the path from a device</a></>}</p>}
        {routes.data && (shown.length ? (
          <RecordTable id="routes" label="Routes" external filters={["q"]} empty="">
            <thead><tr><th>Destination</th><th>Gateway</th><th>State</th><th>Allowed by</th>{fixed && <th>Applies from</th>}<th>Priority and scope</th><th /></tr></thead>
            <tbody>{shown.map((r, i) => {
              const own = !!g?.standalone && r.managed_in === "appliance" && r.gateway === g.device, draft = r.approval === "draft";
              const same = (x: Route) => x.prefix === r.destination && (x.network ?? null) === r.network;
              const draftIndex = own && draft ? g.config.drafts?.findIndex(same) ?? -1 : -1;
              const saved = !own ? undefined : draft ? g.config.drafts?.[draftIndex] : g.config.routes.find((x) => x.prefix === r.destination);
              const blocked = waiting(r) ? blockedBy(r) : null;
              const offered = r.advertised && (r.approval === "pending" || r.approval === "rejected");
              return (
                <tr key={r.id + i}>
                  <td data-sort={r.destination}><strong>{r.destination}</strong>
                    {r.kind === "exit" && <span className="muted small"> internet exit</span>}
                    {saved && <div className="muted small">{saved.interface} · {saved.via ? "via " + saved.via : "directly connected"}</div>}
                    {r.mode && <div className="muted small" title={ROUTE_MODE[r.mode]?.[1]}>{ROUTE_MODE[r.mode]?.[0] ?? r.mode}</div>}
                    {r.overlaps.map((o) => <div key={o} className="muted small">{o}</div>)}
                    {blocked && <div className="error small">{blocked}</div>}</td>
                  <td><a href={"/devices?device=" + r.gateway + "&tab=access"}>{r.gateway_name}</a>{!r.gateway_online && <span className="muted small"> · offline</span>}</td>
                  <td data-sort={r.approval + " " + r.live}><State r={r} /></td>
                  <td data-sort={r.rules.map(rule => rule.name).join(", ")}><AllowedBy r={r} /></td>
                  {fixed && <td>{r.relation && <span title={RELATION[r.relation][1]}>{RELATION[r.relation][0]}</span>}</td>}
                  <td data-sort={r.priority}><RouteSettings key={r.id + r.priority + r.network} r={r} nets={nets.data ?? []} canEdit={canEdit} saved={done} setErr={setErr} />
                    {r.managed_in === "appliance" && <div className="muted small">{r.network_name ? r.network_name + " only" : "All networks"} · set on the appliance</div>}</td>
                  <td className="row-actions">
                    {canEdit && offered && <button disabled={!!blocked} onClick={() => approve(r)}>{approvals.data?.items.some((a) => a.two_person && a.gateway === r.gateway && a.destination === r.destination) ? "Request approval" : "Approve"}</button>}
                    {canEdit && waiting(r) && <button className="ghost" onClick={() => decline(r)}>Decline</button>}
                    <RowMenu label={"More actions for " + r.destination + " on " + r.gateway_name}>
                      {canEdit && r.approval === "approved" && <button className="ghost" onClick={() => check(r)}>{r.check ? "Change the check" : "Check a target"}</button>}
                      {!draft && <a className="button" href={"/policy?route=" + encodeURIComponent(r.destination) + (r.network ? "&network=" + r.network : "")}>Create a rule</a>}
                      {saved && <button className="ghost" disabled={gw.locked} onClick={() => open("edit", saved, undefined, draft ? draftIndex : undefined)}>{draft ? "Edit draft" : "Edit route"}</button>}
                      {canEdit && r.approval === "approved" && <button className="danger" onClick={() => withdraw(r.gateway, r.destination)}>Withdraw approval</button>}
                      {saved && <button className="danger" disabled={gw.locked} onClick={() => open("delete", saved, undefined, draft ? draftIndex : undefined)}>{draft ? "Delete draft" : "Delete route"}</button>}
                      {draft && !saved && <span className="muted small">Only an owner changes drafts</span>}
                    </RowMenu>
                  </td>
                </tr>
              );
            })}</tbody>
          </RecordTable>
        ) : !lookup && (
          <Empty title={text || (network && !fixed) ? "No route matches" : fixed ? "No routes for this network" : exits ? "No exit nodes yet" : "No routes yet"}>
            {exits ? "A device becomes an exit node when it offers the route 0.0.0.0/0. Approve it here, then a firewall rule to the internet exit decides who may use it."
              : fixed ? "Members reach each other directly. A route appears when a gateway offers a subnet; approve it, then a firewall rule decides who may use it."
              : "A route appears when a gateway offers a subnet. Approve it, then a firewall rule decides who may use it."}
          </Empty>
        ))}
        <p className="caveat">The most specific route carries an address. Among its gateways that are connected and whose target answers, a network's own route wins over a global one, then the lowest priority number. Default priority {routes.data?.default_priority ?? 100}.
          {fixed && <> A route for all networks can be limited to one of them under Priority and scope.</>}
          {g && !fixed && !exits && <> <a href="/routing?view=technical">Technical view: the appliance's IPv4 table</a></>}</p>
      </>}
    </Page>
  );
}

/** Routing, Gateways: each device or appliance that offers routes, and how many it carries. */
export function Gateways() {
  const routes = useLoad(() => api.get<{ routes: RouteView[] }>("/routes"));
  useLive(["policy_changed", "device_online", "device_offline", "approval_pending", "route_changed"], routes.reload);
  const gateways = new Map<string, { id: string; name: string; online: boolean; appliance: boolean; list: RouteView[] }>();
  for (const r of routes.data?.routes ?? []) {
    const g = gateways.get(r.gateway) ?? { id: r.gateway, name: r.gateway_name, online: r.gateway_online, appliance: false, list: [] };
    g.appliance ||= r.managed_in === "appliance";
    g.list.push(r);
    gateways.set(r.gateway, g);
  }
  const rows = [...gateways.values()].sort((a, b) => a.name.localeCompare(b.name));
  type Gateway = (typeof rows)[number];
  const live = (g: Gateway, ...states: RouteView["live"][]) => g.list.filter((r) => states.includes(r.live)).length;
  const destination = (r: RouteView) => (r.kind === "exit" ? "internet exit" : r.destination);
  return (
    <Page title="Gateways" description="The devices that carry routes for others.">
      <Err msg={routes.error} />
      {routes.data && <DataTable id="gateways" label="Gateways" rows={rows} rowKey={(g) => g.id}
        columns={[
          { id: "name", label: "Gateway", fixed: true, sort: (g) => g.name, cell: (g) => <><a href={"/devices?device=" + g.id + "&tab=access"}>{g.name}</a>{g.appliance && <span className="muted small"> · this appliance</span>}</> },
          { id: "status", label: "Status", sort: (g) => g.online, cell: (g) => <><span className={g.online ? "dot on" : "dot"} />{g.online ? "Online" : "Offline"}</> },
          { id: "routes", label: "Routes", cell: (g) => <>{g.list.slice(0, 4).map((r, i) => <span key={r.id}>{i > 0 && ", "}<a href={r.kind === "exit" ? "/routing?tab=exit" : "/routing?q=" + encodeURIComponent(r.destination)}>{destination(r)}</a></span>)}{g.list.length > 4 && " and " + (g.list.length - 4) + " more"}</> },
          { id: "carries", label: "Carries now", num: true, sort: (g) => live(g, "active"), cell: (g) => live(g, "active") },
          { id: "standby", label: "Stands by", num: true, sort: (g) => live(g, "standby"), cell: (g) => live(g, "standby") },
          { id: "waiting", label: "Waiting for approval", num: true, sort: (g) => g.list.filter(waiting).length, cell: (g) => { const n = g.list.filter(waiting).length; return n ? <a href="/devices?tab=approvals">{n}</a> : 0; } },
        ]}
        search={rows.length > 5 ? { label: "Search gateways", text: (g) => g.name + " " + g.list.map(destination).join(" ") } : undefined}
        empty={<Empty title="No gateways yet">A device becomes a gateway when it offers a subnet or the internet to others. The appliance is one once a route is added to it under Routes.</Empty>} />}
    </Page>
  );
}

const EFFECTIVE: Record<EffectiveRoute["status"], [string, string]> = {
  granted: ["approved", "Can use"], no_rule: ["pending", "No rule allows it"], no_gateway: ["revoked", "No gateway"], self: ["sel", "This device is the gateway"],
};

/** Device detail: the routes this device receives, through which gateway, and why. */
export function EffectiveRoutes({ id }: { id: string }) {
  const data = useLoad(() => api.get<{ routes: EffectiveRoute[] }>("/devices/" + id + "/effective-routes"), [id]);
  useLive(["policy_changed", "route_changed"], data.reload);
  return (
    <>
      <h2>Routes</h2>
      <Err msg={data.error} />
      {data.data && (data.data.routes.length ? (
        <RecordTable id="effective" label="Effective routes">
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
        </RecordTable>
      ) : <p className="muted">No gateway offers a route this device could use.</p>)}
    </>
  );
}
