// The connections as a picture: every device in a ring with its links, or one device in the middle of its own.
import { useState } from "react";
import { Paths } from "../api";
import { Icon } from "../icons";
import { Empty } from "../ui";
import { PATH_STATE } from "../words";
import { pairLatency, reportText } from "./Paths";

export type Pair = Paths["pairs"][number];
export const pairId = (p: { a: string; b: string }) => p.a + ":" + p.b;

/** One device in the middle of its connections. */
export function PathMap({ id, data, pairs, open, choose }: { id: string; data: Paths; pairs: Pair[]; open: string; choose: (p: Pair) => void }) {
  const d = data.devices[id];
  if (!d) return null;
  return (
    <div className="path-map" aria-label={"Connections of " + d.name}>
      <div className="path-origin"><Icon name="devices" size={30} /><strong>{d.name}</strong><small>{d.online ? "Online" : "Offline"} · {reportText(d)}</small></div>
      <div>
        {pairs.map((p) => {
          const peer = p.a === id ? p.b : p.a, ms = pairLatency(p);
          return (
            <div key={pairId(p)} className={"path-link " + p.state}>
              <div><span>{PATH_STATE[p.state][1]}{ms && " · " + ms}</span></div>
              <button className="ghost" aria-pressed={open === pairId(p)} onClick={() => choose(p)}><Icon name="devices" size={19} /><span>{data.devices[peer]?.name ?? peer}</span></button>
            </div>
          );
        })}
      </div>
    </div>
  );
}

/** More devices than this do not fit in one ring. */
const MOST = 40;
const W = 860;
const KINDS: [Pair["state"], string][] = [["direct", "Direct"], ["relay", "Relayed"], ["offline", "Offline or no report"]];
const lineKind = (s: Pair["state"]) => (s === "mixed" ? "relay" : s === "unknown" ? "offline" : s);
const short = (s: string) => (s.length > 18 ? s.slice(0, 17) + "…" : s);

/** Every device in a ring; a line per pair. A line opens the pair, a device shows only its own connections. */
export function MeshMap({ data, pairs, open, choose, pick }: { data: Paths; pairs: Pair[]; open: string; choose: (p: Pair) => void; pick: (device: string) => void }) {
  const [over, setOver] = useState("");
  const ids = [...new Set(pairs.flatMap((p) => [p.a, p.b]))].sort((a, b) => (data.devices[a]?.name ?? a).localeCompare(data.devices[b]?.name ?? b));
  if (!ids.length) return <Empty title="Nothing to draw">No pair of devices matches. A pair appears once rules let two approved devices talk.</Empty>;
  if (ids.length > MOST) return <Empty title={ids.length + " devices are too many for one map"}>Choose a network or a device above. The list shows every pair.</Empty>;
  const H = Math.max(300, Math.min(560, 200 + ids.length * 16)), rx = W / 2 - 170, ry = H / 2 - 34;
  const at = new Map(ids.map((id, i) => {
    const t = (i / ids.length) * 2 * Math.PI - Math.PI / 2;
    return [id, { x: W / 2 + rx * Math.cos(t), y: H / 2 + ry * Math.sin(t), c: Math.cos(t), s: Math.sin(t) }] as const;
  }));
  const name = (id: string) => data.devices[id]?.name ?? id;
  const about = (p: Pair) => name(p.a) + " and " + name(p.b) + ": " + PATH_STATE[p.state][1].toLowerCase() + (pairLatency(p) && ", " + pairLatency(p));
  // direct links are drawn last, over the others
  const rank = { offline: 0, unknown: 0, relay: 1, mixed: 1, direct: 2 };
  const lines = [...pairs].sort((x, y) => rank[x.state] - rank[y.state]);
  return (
    <figure className="mesh-map" aria-label="Map of connections">
      <figcaption>{KINDS.map(([k, text]) => <span key={k} className={"key " + k}><svg width="26" height="8" aria-hidden="true"><path className={"mesh-line " + k} d="M1 4h24" /></svg>{text}</span>)}
        <span className="muted">Choose a line for its details, or a device for its own connections.</span></figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} role="group" aria-label={ids.length + " devices, " + pairs.length + " connections"} onPointerLeave={() => setOver("")}>
        {lines.map((p) => {
          const a = at.get(p.a)!, b = at.get(p.b)!, id = pairId(p);
          const d = `M${a.x} ${a.y}Q${(a.x + b.x) / 4 + W / 4} ${(a.y + b.y) / 4 + H / 4} ${b.x} ${b.y}`;
          const dim = over && over !== id && over !== p.a && over !== p.b;
          return (
            <g key={id} className={"mesh-pair" + (dim ? " dim" : "") + (open === id ? " open" : "")} onClick={() => choose(p)} onPointerEnter={() => setOver(id)}>
              <title>{about(p)}</title>
              <path className={"mesh-line " + lineKind(p.state)} d={d} />
              <path className="mesh-hit" d={d} />
            </g>
          );
        })}
        {ids.map((id) => {
          const { x, y, c, s } = at.get(id)!, d = data.devices[id];
          const side = c > 0.25 ? "start" : c < -0.25 ? "end" : "middle";
          return (
            <g key={id} className={"mesh-node" + (d?.online ? " online" : "")} role="button" tabIndex={0} aria-label={"Connections of " + name(id) + (d?.online ? "" : ", offline")}
              onClick={() => pick(id)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(id); } }}
              onPointerEnter={() => setOver(id)} onFocus={() => setOver(id)} onBlur={() => setOver("")}>
              <title>{name(id) + (d ? ", " + (d.online ? "online" : "offline") : "")}</title>
              <circle className="mesh-hit" cx={x} cy={y} r="14" />
              <circle cx={x} cy={y} r="7" />
              <text x={side === "middle" ? x : x + (side === "start" ? 13 : -13)} y={side === "middle" ? y + (s > 0 ? 24 : -14) : y + 4} textAnchor={side}>{short(name(id))}</text>
            </g>
          );
        })}
      </svg>
    </figure>
  );
}
