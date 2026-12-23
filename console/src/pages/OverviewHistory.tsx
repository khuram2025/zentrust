import { RecordTable } from "../recordTable";
// How the installation did over the last day or two weeks: devices, traffic and refused connections, per hour.
import { useState } from "react";
import { api, OverviewHistory } from "../api";
import { Err, useLoad } from "../ui";
import { clock, Line, niceTop, Point, Span } from "./PathHistory";

type Hour = OverviewHistory["hours"][number];

/** "1.2 GB"; decimal units, as network traffic is usually given. */
export function size(v: number): string {
  const unit = ["B", "kB", "MB", "GB", "TB"];
  let i = 0;
  while (v >= 1000 && i < unit.length - 1) { v /= 1000; i++; }
  return (i && v < 10 ? Math.round(v * 10) / 10 : Math.round(v)) + " " + unit[i];
}
const count = (v: number) => (Math.round(v * 10) / 10).toLocaleString();

const MEASURES: { label: string; of: (h: Hour) => number | null; text: (v: number) => string; axis: (v: number) => string }[] = [
  { label: "Devices online", of: (h) => h.online, text: count, axis: count },
  { label: "Devices needing attention", of: (h) => h.attention, text: count, axis: count },
  { label: "Traffic between devices", of: (h) => h.bytes, text: size, axis: size },
  { label: "Connections refused", of: (h) => h.denied, text: count, axis: count },
];

export function History() {
  const [hours, setHours] = useState(24);
  const [table, setTable] = useState(false);
  const path = "/overview/history?hours=" + hours;
  const { data, error } = useLoad(() => api.get<OverviewHistory>(path), [path]);
  const by = new Map(data?.hours.map((h) => [h.at, h]));
  const slots = data ? Array.from({ length: hours }, (_, i) => data.since + i * 3600) : [];
  // an hour without a row had no controller running: a gap, not a zero
  const lines = MEASURES.map((m) => slots.map((at): Point => {
    const h = by.get(at), v = h ? m.of(h) : null;
    return { at, v, text: v == null ? "not recorded" : m.text(v) };
  }));
  return (
    <section className="card" aria-label="History">
      <div className="line"><h2>Over time</h2>
        <div className="row"><Span hours={hours} set={setHours} />
          {data && data.hours.length > 0 && <button className="ghost" aria-pressed={table} onClick={() => setTable(!table)}>{table ? "Show charts" : "Show as a table"}</button>}</div></div>
      <Err msg={error} />
      {data && (!data.hours.length ? <p className="muted">Nothing recorded yet. The first point appears a few minutes after the controller starts, and two weeks are kept.</p>
        : table ? <RecordTable id="overview-history" label="Overview history">
          <thead><tr><th>Hour</th>{MEASURES.map((m) => <th key={m.label}>{m.label}</th>)}</tr></thead>
          <tbody>{slots.map((at, i) => by.has(at) && <tr key={at}><td data-sort={at}>{clock(at, true)}</td>{lines.map((l, n) => <td key={n}>{l[i].v == null ? "—" : l[i].text}</td>)}</tr>).reverse()}</tbody>
        </RecordTable>
        : <div className="trends two">{MEASURES.map((m, n) => <Line key={m.label} label={m.label} points={lines[n]} top={niceTop(lines[n])} axis={m.axis} />)}</div>)}
      {data && data.hours.length > 0 && <p className="caveat">Devices are averages of each hour, the others are totals; the last hour is still running. Traffic is what devices report sending to each other.
        {data.reporting ? "" : <> Refused connections are not counted while devices do not report them: <a href="/system?tab=advanced&section=flows">Flow reporting</a>.</>}</p>}
    </section>
  );
}
