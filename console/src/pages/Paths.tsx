// How devices reach each other: directly or through the relay, why relayed, the round trip, and the path
// policy each network sets. Devices on older clients do not report paths; the pages say so.
import { useState } from "react";
import { api, DevicePaths, PathPolicy, Paths, PathSide, when } from "../api";
import { act, Badge, Empty, Err, Page, Table, Toolbar, useLoad } from "../ui";
import { useLive } from "../live";
import { useParams } from "./security";
import { ago, PATH_POLICY, PATH_STATE, RELAY_REASON, rtt } from "../words";

/** The shared live read of every pair's path. */
export function usePaths() {
  const paths = useLoad(() => api.get<Paths>("/paths"));
  useLive(["path_changed", "device_online", "device_offline", "policy_changed"], paths.reload);
  return paths;
}

const reasons = (sides: (PathSide | undefined)[]) =>
  [...new Set(sides.filter((s) => s && !s.direct && s.relay_reason && s.relay_reason !== "peer_offline").map((s) => RELAY_REASON[s!.relay_reason!] ?? s!.relay_reason!))];

const latency = (sides: (PathSide | undefined)[]) => {
  const r = sides.map((s) => s?.rtt_us).filter((x): x is number => x != null);
  return r.length ? rtt(Math.min(...r)) : "";
};

/** Whether a device reports paths; an online device without reports runs a client that does not. */
export function reportText(d: Paths["devices"][string] | undefined): string {
  if (!d) return "";
  if (d.reported) return "Reported " + ago(d.reported);
  return d.online ? "Does not report paths" + (d.agent ? " (client " + d.agent + ")" : "") : "Offline";
}

/** One member's paths to the other members of a network, for the Members tab. */
export function MemberPath({ paths, network, device }: { paths: Paths | null; network: string; device: string }) {
  if (!paths) return null;
  const d = paths.devices[device];
  const mine = paths.pairs.filter((p) => p.networks.includes(network) && (p.a === device || p.b === device));
  const count = (s: string) => mine.filter((p) => p.state === s).length;
  const why = reasons(mine.flatMap((p) => [p.a_side, p.b_side]));
  if (!mine.length) return <span className="muted">{d && !d.reported && d.online ? reportText(d) : "No peer in this network"}</span>;
  return (
    <span title={reportText(d)}>
      {(["direct", "relay", "mixed", "offline", "unknown"] as const).filter((s) => count(s)).map((s) => (
        <Badge key={s} kind={PATH_STATE[s][0]}>{count(s)} {PATH_STATE[s][1].toLowerCase()}</Badge>
      ))}
      {why.length > 0 && <div className="muted small">{why.join(", ")}</div>}
      {d && !d.reported && <div className="muted small">{reportText(d)}</div>}
    </span>
  );
}

/** A network's path policy: how its members reach each other. */
export function PathPolicyForm({ id, canEdit, saved }: { id: string; canEdit: boolean; saved: () => void }) {
  const read = useLoad(() => api.get<{ network: string; policy: PathPolicy }>("/networks/" + id + "/path-policy"), [id]);
  useLive(["policy_changed"], read.reload);
  const current = read.data?.policy ?? "automatic";
  const [choice, choose] = useState<PathPolicy | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [ok, say] = useState(false);
  const v = choice ?? current;
  const run = act(setErr, () => { choose(null); say(true); read.reload(); saved(); });
  return (
    <form className="inline-form" aria-label="Path policy" onSubmit={(e) => { e.preventDefault(); if (choice && choice !== current) run(() => api.put("/networks/" + id + "/path-policy", { policy: choice })); }}>
      <label>How members connect
        <select aria-label="Path policy" value={v} disabled={!canEdit || !read.data} onChange={(e) => { say(false); choose(e.target.value as PathPolicy); }}>
          {(Object.keys(PATH_POLICY) as PathPolicy[]).map((p) => <option key={p} value={p}>{PATH_POLICY[p][0]}</option>)}
        </select>
      </label>
      {canEdit && <button disabled={!choice || choice === current}>Save path policy</button>}
      <small className="muted">{PATH_POLICY[v][1]} Older clients ignore it.</small>
      {ok && <span className="ok" role="status">Saved.</span>}
      <Err msg={err || read.error} />
    </form>
  );
}

/** Device detail: this device's path to each peer it may reach. */
export function DevicePathsPanel({ id }: { id: string }) {
  const data = useLoad(() => api.get<DevicePaths>("/paths/devices/" + id), [id]);
  useLive(["path_changed", "device_online", "device_offline"], data.reload);
  const d = data.data;
  return (
    <>
      <h2>Paths</h2>
      <Err msg={data.error} />
      {d && <p className="caveat">{d.reported ? "Reported " + ago(d.reported) : d.online ? "This device does not report paths" + (d.agent ? " (client " + d.agent + ")" : "") + "." : "Offline; paths show once it connects."}</p>}
      {d && (d.peers.length ? (
        <Table>
          <thead><tr><th>Peer</th><th>Path</th><th>Why relayed</th><th>Round trip</th><th>Policy</th></tr></thead>
          <tbody>{d.peers.map((p) => (
            <tr key={p.peer}>
              <td><a href={"/devices?device=" + p.peer + "&tab=access"}>{p.name ?? p.peer}</a>{!p.online && <span className="muted"> · offline</span>}</td>
              <td><Badge kind={PATH_STATE[p.state]?.[0] ?? ""}>{PATH_STATE[p.state]?.[1] ?? p.state}</Badge></td>
              <td>{p.relay_reason ? RELAY_REASON[p.relay_reason] ?? p.relay_reason : ""}</td>
              <td>{rtt(p.rtt_us)}</td>
              <td>{PATH_POLICY[p.policy][0]}{p.reported_policy && p.reported_policy !== p.policy && <span className="muted small"> · device enforces {PATH_POLICY[p.reported_policy][0].toLowerCase()}</span>}</td>
            </tr>
          ))}</tbody>
        </Table>
      ) : <p className="muted">No peer this device may reach.</p>)}
    </>
  );
}

/** Monitor, Paths: every pair of devices that may talk, and how they connect now. */
export function PathsView() {
  const paths = usePaths();
  const { params, change } = useParams();
  const network = params.get("network") ?? "";
  const [state, filter] = useState("");
  const data = paths.data;
  const name = (id: string) => data?.devices[id]?.name ?? id;
  const net = data?.networks.find((n) => n.id === network);
  const s = net?.summary ?? data?.summary;
  const pairs = (data?.pairs ?? []).filter((p) => (!network || p.networks.includes(network)) && (!state || p.state === state));
  const silent = Object.entries(data?.devices ?? {}).map(([, d]) => d).filter((d) => d.online && !d.reported);
  return (
    <Page title="Paths" description="Whether each pair of devices that may talk connects directly or through the relay, and why."
      actions={<button className="ghost" onClick={paths.reload}>Refresh</button>}>
      <Toolbar>
        <select aria-label="Filter network" value={network} onChange={(e) => change({ network: e.target.value }, true)}>
          <option value="">All networks</option>
          {data?.networks.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
        </select>
        <select aria-label="Filter path" value={state} onChange={(e) => filter(e.target.value)}>
          <option value="">Every path</option>
          {(Object.keys(PATH_STATE) as (keyof typeof PATH_STATE)[]).map((k) => <option key={k} value={k}>{PATH_STATE[k][1]}</option>)}
        </select>
      </Toolbar>
      <Err msg={paths.error} />
      {s && <div className="facts-line" aria-label="Path summary">
        <span><strong>{s.pairs}</strong> pairs</span>
        <span><strong>{s.direct}</strong> direct</span>
        <span><strong>{s.relay}</strong> relayed</span>
        <span><strong>{s.mixed}</strong> mixed</span>
        <span><strong>{s.offline}</strong> offline</span>
        <span><strong>{s.unknown}</strong> no report</span>
        {s.direct_ratio != null && <span><strong>{Math.round(s.direct_ratio * 100)}%</strong> of connected pairs direct</span>}
        {net && <span>Path policy: <strong>{PATH_POLICY[net.policy][0]}</strong></span>}
        {data && <span>As of {when(data.at)}</span>}
      </div>}
      {silent.length > 0 && <p className="caveat" role="note">
        Not reporting paths: {silent.map((d) => d.name + (d.agent ? " (client " + d.agent + ")" : "")).join(", ")}. Their pairs show as no report.
      </p>}
      {data && (pairs.length ? (
        <Table>
          <thead><tr><th>Device</th><th>Peer</th><th>Path</th><th>Why relayed</th><th>Round trip</th><th>Policy</th><th>Last report</th></tr></thead>
          <tbody>{pairs.map((p) => {
            const last = Math.max(data.devices[p.a]?.reported ?? 0, data.devices[p.b]?.reported ?? 0);
            return (
              <tr key={p.a + p.b}>
                <td><a href={"/devices?device=" + p.a + "&tab=access"}>{name(p.a)}</a></td>
                <td><a href={"/devices?device=" + p.b + "&tab=access"}>{name(p.b)}</a></td>
                <td><Badge kind={PATH_STATE[p.state][0]}>{PATH_STATE[p.state][1]}</Badge></td>
                <td>{reasons([p.a_side, p.b_side]).join(", ")}</td>
                <td>{latency([p.a_side, p.b_side])}</td>
                <td>{PATH_POLICY[p.policy][0]}</td>
                <td>{last ? ago(last) : <span className="muted">{[p.a, p.b].map((id) => !data.devices[id]?.reported && name(id) + ": " + reportText(data.devices[id]).toLowerCase()).filter(Boolean).join("; ")}</span>}</td>
              </tr>
            );
          })}</tbody>
        </Table>
      ) : (
        <Empty title={network || state ? "No pair matches" : "No device pairs yet"}>
          A pair appears once rules let two approved devices talk. Each device reports its paths while it is online.
        </Empty>
      ))}
    </Page>
  );
}
