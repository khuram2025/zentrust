import { RecordTable } from "../recordTable";
// How connections were over the last day or two weeks: the share that ran direct and the round trip, per hour.
import { useState } from "react";
import { api, PathHistory } from "../api";
import { Err, useLoad } from "../ui";
import { rtt } from "../words";

export type Point = { at: number; v: number | null; text: string };
const DAY = 86400;
export const clock = (t: number, long: boolean) =>
  new Date(t * 1000).toLocaleString([], long ? { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" } : { hour: "2-digit", minute: "2-digit" });

/** A round number at or above the highest point, whose half is round too. */
export function niceTop(points: Point[]): number {
  const most = Math.max(2, ...points.map((p) => p.v ?? 0));
  const ten = 10 ** Math.floor(Math.log10(most));
  return [1, 2, 4, 10].map((n) => n * ten).find((n) => n >= most && n > 1)!;
}

/** The two ranges a history is shown for. */
export function Span({ hours, set }: { hours: number; set: (h: number) => void }) {
  return <div className="segment" role="group" aria-label="Time range">{([[24, "24 hours"], [336, "14 days"]] as const).map(([h, text]) =>
    <button key={h} className="ghost" aria-pressed={hours === h} onClick={() => set(h)}>{text}</button>)}</div>;
}

/** One measure over time. Hours without a sample are gaps, not zeros. */
export function Line({ label, points, top, axis }: { label: string; points: Point[]; top: number; axis: (v: number) => string }) {
  const [over, setOver] = useState<number | null>(null);
  const W = 560, H = 132, L = 46, R = 10, T = 10, B = 22;
  const x = (i: number) => L + ((W - L - R) * i) / Math.max(1, points.length - 1);
  const y = (v: number) => T + (H - T - B) * (1 - Math.min(1, v / top));
  const runs: number[][] = [];
  points.forEach((p, i) => { if (p.v == null) return; if (i && points[i - 1].v != null) runs[runs.length - 1].push(i); else runs.push([i]); });
  const long = points.length > 25, p = over == null ? null : points[over];
  const ticks = [0, Math.floor((points.length - 1) / 2), points.length - 1];
  return (
    <figure className="trend" aria-label={label}>
      <figcaption><strong>{label}</strong><span>{p ? clock(p.at, true) + ": " + p.text : ""}</span></figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={label + " per hour"} onPointerLeave={() => setOver(null)}
        onPointerMove={(e) => { const r = e.currentTarget.getBoundingClientRect(), at = (((e.clientX - r.left) / r.width) * W - L) / (W - L - R); setOver(Math.max(0, Math.min(points.length - 1, Math.round(at * (points.length - 1))))); }}>
        {[0, top / 2, top].map((v) => <g key={v}><path className="grid" d={`M${L} ${y(v)}H${W - R}`} /><text x={L - 7} y={y(v) + 4} textAnchor="end">{axis(v)}</text></g>)}
        {ticks.map((i, n) => <text key={i} x={x(i)} y={H - 5} textAnchor={n === 0 ? "start" : n === 1 ? "middle" : "end"}>{n === 2 ? "Now" : clock(points[i].at, long)}</text>)}
        {runs.map((r) => r.length > 1
          ? <path key={r[0]} className="trend-line" d={r.map((i, n) => (n ? "L" : "M") + x(i) + " " + y(points[i].v!)).join("")} />
          : <circle key={r[0]} className="trend-dot" cx={x(r[0])} cy={y(points[r[0]].v!)} r="4" />)}
        {p && <path className="cross" d={`M${x(over!)} ${T}V${H - B}`} />}
        {p?.v != null && <circle className="trend-dot" cx={x(over!)} cy={y(p.v)} r="4" />}
      </svg>
    </figure>
  );
}

/** For one pair, or for all pairs together. */
export function History({ pair }: { pair?: { a: string; b: string } }) {
  const [hours, setHours] = useState(24);
  const [table, setTable] = useState(false);
  const path = "/paths/history" + (pair ? "/" + pair.a + "/" + pair.b : "") + "?hours=" + hours;
  const { data, error } = useLoad(() => api.get<PathHistory>(path), [path]);
  const by = new Map(data?.hours.map((h) => [h.at, h]));
  const slots = data ? Array.from({ length: hours }, (_, i) => data.since + i * 3600) : [];
  const share = slots.map((at): Point => {
    const h = by.get(at), all = h ? h.direct + h.relay : 0;
    return { at, v: all ? (h!.direct / all) * 100 : null, text: all ? Math.round((h!.direct / all) * 100) + "% direct" : "no sample" };
  });
  const time = slots.map((at): Point => { const v = by.get(at)?.rtt_us; return { at, v: v == null ? null : v / 1000, text: v == null ? "no sample" : rtt(v) }; });
  const most = Math.max(1, ...time.map((p) => p.v ?? 0));
  const nice = [2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000].find((n) => n >= most) ?? Math.ceil(most / 1000) * 1000;
  return (
    <section className="path-history" aria-label="History">
      <div className="line">
        <Span hours={hours} set={setHours} />
        {data && data.hours.length > 0 && <button className="ghost" aria-pressed={table} onClick={() => setTable(!table)}>{table ? "Show charts" : "Show as a table"}</button>}
      </div>
      <Err msg={error} />
      {data && (!data.hours.length ? <p className="muted">No samples in this time. {pair ? "This connection is" : "Connections are"} sampled every five minutes while both devices are online, and kept for two weeks.</p>
        : table ? <RecordTable id="path-history" label="Path history">
          <thead><tr><th>Hour</th><th>Direct</th><th>Round trip</th></tr></thead>
          <tbody>{slots.map((at, i) => by.has(at) && <tr key={at}><td data-sort={at}>{clock(at, true)}</td><td>{share[i].text.replace(" direct", "")}</td><td>{by.get(at)!.rtt_us == null ? "—" : time[i].text}</td></tr>).reverse()}</tbody>
        </RecordTable>
        : <div className="trends">
          <Line label={pair ? "Time connected directly" : "Pairs connected directly"} points={share} top={100} axis={(v) => v + "%"} />
          <Line label="Average round trip" points={time} top={nice} axis={(v) => v + " ms"} />
        </div>)}
      {data && data.hours.length > 0 && <p className="caveat">{Math.round((data.direct_ratio ?? 0) * 100)}% direct over {hours / 24 === 1 ? "24 hours" : hours * 3600 / DAY + " days"}. The round trip is of the path in use; through the relay it is what both devices measure to it.</p>}
    </section>
  );
}
