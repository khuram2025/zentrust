import { RecordTable } from "../recordTable";
// Monitor, Connections: every pair of devices that may talk, how they connect now, and what each end of a pair
// measured; the same as a map, and how it was over the last two weeks.
import { PairState, when } from "../api";
import { DataTable } from "../table";
import { Badge, Empty, Err, Page, Panel, Toolbar } from "../ui";
import { DeviceName, Node, useParams, useSecurity } from "./security";
import { Advice, ConnectionTest } from "./PathCheck";
import { History } from "./PathHistory";
import { MeshMap, Pair, pairId, PathMap } from "./PathMap";
import { pairLatency, reasons, reportText, usePaths } from "./Paths";
import { ago, PATH_POLICY, PATH_STATE, rtt } from "../words";

const VIEWS = [["", "List"], ["map", "Map"], ["history", "History"]] as const;

function size(b: number) {
  const unit = Math.min(4, Math.floor(Math.log2(Math.max(b, 1)) / 10));
  return (b / 1024 ** unit).toFixed(unit ? 1 : 0) + " " + ["B", "KiB", "MiB", "GiB", "TiB"][unit];
}

/** What device `a` last measured on its connection to `b`; a report older than 20 seconds is not current. */
function measured(a: Node, b: Node, now: number) {
  const sample = a.observation?.links.find((s) => s.peer === b.id);
  const fresh = !!sample && a.online && now - (a.observation?.at || 0) < 20;
  const text = !a.online || !b.online ? "Offline" : !sample ? "No report" : !fresh ? "Report is old" : sample.direct ? "Direct" : "Relayed";
  return { text, sample: fresh ? sample : null };
}

/** Both ends of one pair, as each device reports it. */
function PairDetail({ a, b, relay }: { a: string; b: string; relay?: number }) {
  const { data, devices, error } = useSecurity(5000);
  const x = devices.find((n) => n.id === a), y = devices.find((n) => n.id === b);
  return (
    <div className="pair-detail" aria-label="Connection details">
      <Err msg={error} />
      {!data ? !error && <p className="muted">Loading…</p> : !x || !y ? <p className="muted">One of these devices is no longer enrolled.</p> : <>
        <RecordTable id="peer-links" label="Connection reports">
          <thead><tr><th>Reported by</th><th>Path</th><th>Round trip</th><th>Last handshake</th><th>Sent</th><th>Received</th></tr></thead>
          <tbody>{[[x, y], [y, x]].map(([n, peer]) => {
            const { text, sample } = measured(n, peer, data.at);
            return (
              <tr key={n.id}>
                <td data-sort={n.name}><DeviceName node={n} /></td><td>{text}</td>
                <td>{sample?.direct && sample.rtt_us != null ? (sample.rtt_us / 1000).toFixed(2) + " ms" : sample && !sample.direct && relay != null ? "about " + rtt(relay) : "—"}</td>
                <td data-sort={sample?.handshake_secs}>{sample?.handshake_secs != null ? sample.handshake_secs + " s ago" : "—"}</td>
                <td data-sort={sample?.tx}>{sample ? size(sample.tx) : "—"}</td><td data-sort={sample?.rx}>{sample ? size(sample.rx) : "—"}</td>
              </tr>
            );
          })}</tbody>
        </RecordTable>
        <p className="caveat"><a href={"/policy?tab=test&mode=devices&src=device:" + a + "&dst=device:" + b}>What the rules allow between these two</a></p>
      </>}
    </div>
  );
}

export default function Connections({ canTest }: { canTest: boolean }) {
  const paths = usePaths();
  const { params, change } = useParams();
  const network = params.get("network") ?? "", device = params.get("device") ?? "", state = params.get("state") ?? "", view = params.get("view") ?? "";
  const data = paths.data;
  const name = (id: string) => data?.devices[id]?.name ?? id;
  const net = data?.networks.find((n) => n.id === network);
  const s = net?.summary ?? data?.summary;
  const pairs = (data?.pairs ?? []).filter((p) => (!network || p.networks.includes(network)) && (!device || p.a === device || p.b === device) && (!state || p.state === state));
  // the open pair is in the address; earlier links name it as a device and its peer
  const peer = params.get("peer");
  const linked = peer && data?.pairs.find((p) => (p.a === device && p.b === peer) || (p.b === device && p.a === peer));
  const open = params.get("pair") ?? (linked ? pairId(linked) : "");
  const choose = (p: Pair) => change({ pair: open === pairId(p) ? "" : pairId(p), peer: "" }, true);
  const shown = data?.pairs.find((p) => pairId(p) === open);
  const last = (p: Pair) => Math.max(data?.devices[p.a]?.reported ?? 0, data?.devices[p.b]?.reported ?? 0);
  const silent = Object.values(data?.devices ?? {}).filter((d) => d.online && !d.reported);
  const devices = Object.entries(data?.devices ?? {}).sort((a, b) => a[1].name.localeCompare(b[1].name));
  return (
    <Page title="Connections" description="Whether each pair of devices that may talk connects directly or through the relay, and why."
      panel={shown && <Panel title={name(shown.a) + " and " + name(shown.b)} onClose={() => choose(shown)}>
        {data && <Advice pair={shown} data={data} />}
        <PairDetail a={shown.a} b={shown.b} relay={shown.relay_rtt_us} />
        {data && <ConnectionTest pair={shown} data={data} canTest={canTest} />}
        <h3>History</h3>
        <History pair={shown} />
      </Panel>}>
      <Toolbar>
        <div className="segment" role="group" aria-label="Show as">{VIEWS.map(([id, text]) => <button key={id} className="ghost" aria-pressed={view === id} onClick={() => change({ view: id, ...(id === "history" && { pair: "", peer: "" }) }, true)}>{text}</button>)}</div>
        {view !== "history" && <>
        <select aria-label="Filter network" value={network} onChange={(e) => change({ network: e.target.value }, true)}>
          <option value="">All networks</option>
          {data?.networks.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
        </select>
        <select aria-label="Filter device" value={device} onChange={(e) => change({ device: e.target.value, peer: "", pair: "" }, true)}>
          <option value="">All devices</option>
          {devices.map(([id, d]) => <option key={id} value={id}>{d.name}</option>)}
        </select>
        <select aria-label="Filter path" value={state} onChange={(e) => change({ state: e.target.value }, true)}>
          <option value="">Every path</option>
          {(Object.keys(PATH_STATE) as PairState[]).map((k) => <option key={k} value={k}>{PATH_STATE[k][1]}</option>)}
        </select>
        {(network || device || state) && <button className="ghost" onClick={() => change({ network: "", device: "", state: "", peer: "", pair: "" }, true)}>Clear filters</button>}
        </>}
      </Toolbar>
      <Err msg={paths.error} />
      {s && <div className="facts-line" aria-label="Path summary">
        <span><strong>{s.pairs}</strong> {s.pairs === 1 ? "pair" : "pairs"}</span>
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
      {view === "history" && <><h2>All connections</h2><History /></>}
      {data && view === "map" && !device && <MeshMap data={data} pairs={pairs} open={open} choose={choose} pick={(id) => change({ device: id, peer: "", pair: "" })} />}
      {data && view !== "history" && device && pairs.length > 0 && <PathMap id={device} data={data} pairs={pairs} open={open} choose={choose} />}
      {data && (view === "" || (view === "map" && device && !pairs.length)) && <DataTable id="connections" label="Connections" rows={pairs} rowKey={pairId} open={open} onOpen={choose}
        columns={[
          { id: "device", label: "Device", fixed: true, sort: (p) => name(p.a), cell: (p) => <a href={"/devices?device=" + p.a + "&tab=access"}>{name(p.a)}</a> },
          { id: "peer", label: "Peer", fixed: true, sort: (p) => name(p.b), cell: (p) => <a href={"/devices?device=" + p.b + "&tab=access"}>{name(p.b)}</a> },
          { id: "path", label: "Path", sort: (p) => PATH_STATE[p.state][1], cell: (p) => <Badge kind={PATH_STATE[p.state][0]}>{PATH_STATE[p.state][1]}</Badge> },
          { id: "why", label: "Why relayed", sort: (p) => reasons([p.a_side, p.b_side]).join(), cell: (p) => reasons([p.a_side, p.b_side]).join(", ") },
          { id: "rtt", label: "Round trip", num: true, sort: (p) => [p.a_side?.rtt_us, p.b_side?.rtt_us, p.relay_rtt_us].filter((x) => x != null).sort((a, b) => a! - b!)[0], cell: pairLatency },
          { id: "policy", label: "Policy", sort: (p) => PATH_POLICY[p.policy][0], cell: (p) => PATH_POLICY[p.policy][0] },
          { id: "report", label: "Last report", sort: last, cell: (p) => (last(p) ? ago(last(p)) : <span className="muted">{[p.a, p.b].map((id) => !data.devices[id]?.reported && name(id) + ": " + reportText(data.devices[id]).toLowerCase()).filter(Boolean).join("; ")}</span>) },
        ]}
        actions={(p) => <button className="ghost" aria-expanded={open === pairId(p)} aria-label={"Details of " + name(p.a) + " and " + name(p.b)} onClick={() => choose(p)}>{open === pairId(p) ? "Hide" : "Details"}</button>}
        empty={<Empty title={network || device || state ? "No pair matches" : "No device pairs yet"}>
          A pair appears once rules let two approved devices talk. Each device reports its paths while it is online.
        </Empty>} />}
    </Page>
  );
}
