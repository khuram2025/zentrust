import { RecordTable } from "../recordTable";
// Routing tools: which way traffic from one device to an address goes and why, and the tags whose devices may offer
// routes without waiting for approval.
import { FormEvent, useEffect, useState } from "react";
import { api, Device, PathTo, RouteTrust } from "../api";
import { useLive } from "../live";
import { act, Badge, isPending, confirmAction, Empty, Err, Page, useLoad } from "../ui";
import { DataTable } from "../table";
import { validNet } from "./PolicyObjects";
import { useParams } from "./security";

const KIND: Record<PathTo["kind"], [badge: string, text: string]> = {
  device: ["approved", "Directly over the mesh"], gateway: ["approved", "Through a gateway"], own_gateway: ["sel", "Its own connection"],
  self: ["sel", "This device"], blocked: ["revoked", "Not allowed"], unused: ["pending", "No such device"], outside: ["", "Outside ZenTrust"],
};
const portText = (p: string) => (p === "any" ? "every port" : p === "icmp" ? "ping" : p.replace(":", " ").replace(" *", " (all ports)"));
const device = (id: string, name: string | null) => <a href={"/devices?device=" + id + "&tab=access"}>{name ?? id}</a>;

/** Routing, Test a path. The device and address are in the address bar, so an answer can be linked. */
export function PathTest() {
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const { params, change } = useParams();
  const from = params.get("device") ?? "", to = params.get("address") ?? "";
  const [src, setSrc] = useState(from), [ip, setIp] = useState(to);
  const [r, setResult] = useState<PathTo | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const usable = (devices.data ?? []).filter((d) => d.state === "approved");
  const load = () => {
    if (!from || !validNet(to + "/32")) return setResult(null);
    api.get<PathTo>("/devices/" + from + "/path-to?address=" + to).then((x) => { setResult(x); setErr(null); }, (e) => { setErr((e as Error).message); setResult(null); });
  };
  useEffect(() => { setSrc(from); setIp(to); load(); }, [from, to]);
  useLive(["policy_changed", "route_changed", "device_online", "device_offline"], load);
  const problem = !src ? "Choose a device." : !validNet(ip.trim() + "/32") ? "Enter an IPv4 address." : "";
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (problem) return;
    if (src === from && ip.trim() === to) load();
    else change({ device: src, address: ip.trim() });
  };
  return (
    <Page title="Test a path" description="Which way traffic from a device to an address goes, and why another route is not used.">
      <form className="inline-form" aria-label="Test a path" onSubmit={submit}>
        <label>From<select aria-label="From device" value={src} onChange={(e) => setSrc(e.target.value)}>
          <option value="">Choose a device</option>
          {usable.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
        </select></label>
        <label>To<input aria-label="To address" placeholder="10.20.0.5" value={ip} onChange={(e) => setIp(e.target.value)} /></label>
        <button disabled={!!problem}>Test</button>
        {problem && (src || ip) && <small className="muted" aria-live="polite">{problem}</small>}
      </form>
      <Err msg={err || devices.error} />
      {r ? <>
        <div className="card" aria-label="Path">
          <div className="verdict"><Badge kind={KIND[r.kind][0]}>{KIND[r.kind][1]}</Badge><span>{r.summary}</span></div>
          {r.peer && !r.peer.online && <p className="bad">{r.peer.name} is offline, so nothing arrives now.</p>}
          {r.ports.length > 0 && <p>Open there: {r.ports.map(portText).join(", ")}{r.rules.length > 0 && <>, by {r.rules.map((x, i) => <span key={x.id}>{i > 0 && ", "}<a href={"/policy?edit=" + x.id}>{x.name}</a></span>)}</>}.</p>}
          {r.kind === "blocked" && <p><a href="/policy?tab=test">Explain the connection</a> to see which rule is missing or not met.</p>}
          {r.notes.map((n) => <p key={n} className="caveat">{n}</p>)}
        </div>
        {r.considered.length > 0 && <>
          <h2>Routes that cover {r.address}</h2>
          <RecordTable id="considered" label="Considered routes">
            <thead><tr><th>Destination</th><th>Gateway</th><th>Used</th><th>Why</th></tr></thead>
            <tbody>{r.considered.map((c) => (
              <tr key={c.destination}>
                <td><strong>{c.destination}</strong>{c.destination === "0.0.0.0/0" && <span className="muted small"> internet exit</span>}</td>
                <td>{c.gateway ? device(c.gateway, c.gateway_name) : <span className="muted">None</span>}</td>
                <td>{c.used ? <Badge kind="approved">Used</Badge> : <span className="muted">No</span>}</td>
                <td>{c.reason}{c.candidates?.filter((x) => !x.chosen).map((x) => <div key={x.gateway} className="muted small">{x.name}: {x.reason}</div>)}</td>
              </tr>
            ))}</tbody>
          </RecordTable>
        </>}
      </> : !err && <Empty title="Choose a device and an address">The answer comes from what that device holds now: the gateway it uses, the ports that are open, and why other routes are left out.</Empty>}
    </Page>
  );
}

/** Routing, Automatic approval. */
export function RouteTrusts({ canEdit }: { canEdit: boolean }) {
  const list = useLoad(() => api.get<{ items: RouteTrust[]; two_person?: boolean }>("/route-auto-approvals"));
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  useLive(["policy_changed", "approval_pending"], list.reload);
  const [tag, setTag] = useState(""), [prefix, setPrefix] = useState("");
  const [err, setErr] = useState<string | null>(null), [note, say] = useState("");
  const tags = [...new Set((devices.data ?? []).flatMap((d) => d.tags))].sort();
  const net = prefix.trim(), ready = !!tag.trim() && validNet(net);
  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    const name = tag.trim().replace(/^tag:/, "");
    const waiting = (devices.data ?? []).filter((d) => d.state === "approved" && d.tags.includes(name)).length;
    if (!(await confirmAction({ title: "Trust tag:" + name + " for " + (net === "0.0.0.0/0" ? "the internet exit" : net) + "?",
      body: (list.data?.two_person ? "Only the " + waiting + " approved devices reviewed with this tag can then " : "Every approved device with this tag, now " + waiting + ", can then ") + (net === "0.0.0.0/0" ? "act as an exit node" : "offer any subnet inside " + net) + " without asking. Rules still decide who may use a route.", action: "Trust this tag" }))) return;
    setErr(null); say("");
    try {
      const result = await api.post<{ approved: number }>("/route-auto-approvals", { tag: name, prefix: net });
      const { approved } = result;
      say(isPending(result) ? "Waiting for review in Policy → Pending changes." : approved ? approved + (approved === 1 ? " waiting route was" : " waiting routes were") + " approved." : "Saved. No route waited for this.");
      setTag(""); setPrefix("");
      list.reload();
    } catch (x) { setErr((x as Error).message); }
  };
  const run = act(setErr, () => { say("Removed. Routes already approved stay approved."); list.reload(); });
  return (
    <Page title="Automatic approval" description="Tags whose devices may offer subnets without waiting for approval.">
      <Err msg={err || list.error} />
      {list.data?.two_person && <p className="muted">Only gateways reviewed with a tag can receive new automatic approvals. Remove and resubmit an older trust rule to include additional gateways. Withdraw existing routes separately.</p>}
      {note && <div className="ok" role="status">{note}</div>}
      {canEdit && <form className="inline-form" aria-label="Trust a tag" onSubmit={add}>
        <label>Devices with tag<input aria-label="Tag" list="route-tags" placeholder="router" value={tag} onChange={(e) => setTag(e.target.value)} /></label>
        <datalist id="route-tags">{tags.map((t) => <option key={t} value={t} />)}</datalist>
        <label>may offer subnets inside<input aria-label="Prefix" placeholder="10.0.0.0/8" value={prefix} onChange={(e) => setPrefix(e.target.value)} /></label>
        <button disabled={!ready}>Trust tag</button>
      </form>}
      {list.data && <DataTable id="route-trust" label="Automatic approval" rows={list.data.items} rowKey={(t) => t.id}
        columns={[
          { id: "tag", label: "Tag", fixed: true, sort: (t) => t.tag, cell: (t) => <Badge kind="tag">tag:{t.tag}</Badge> },
          { id: "prefix", label: "May offer", sort: (t) => t.prefix, cell: (t) => (t.prefix === "0.0.0.0/0" ? "The internet exit" : "Subnets inside " + t.prefix) },
          { id: "devices", label: "Devices and their approved routes", cell: (t) => (t.devices.length ? t.devices.map((d) => <div key={d.id}>{device(d.id, d.name)} <span className="muted small">{d.routes.join(", ") || "no route yet"}</span></div>)
            : <span className="muted">{list.data?.two_person ? "No reviewed gateway currently has this tag" : "No approved device has this tag"}</span>) },
        ]}
        actions={canEdit ? (t) => <button className="ghost" onClick={async () => {
          if (await confirmAction({ title: "Stop trusting tag:" + t.tag + "?", body: "New routes of these devices wait for approval again. Routes already approved stay approved.", action: "Stop trusting", danger: true }))
            run(() => api.del("/route-auto-approvals/" + t.id));
        }}>Remove</button> : undefined}
        empty={<Empty title="Every route waits for approval">Trust a tag here to let its devices offer subnets without asking, for example routers you manage yourself. A route you decline or withdraw stays that way.</Empty>} />}
      <p className="caveat">0.0.0.0/0 stands for the internet exit only. Trusting it does not approve subnets.</p>
    </Page>
  );
}
