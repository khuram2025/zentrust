import { useEffect, useState } from "react";
import { api, Unmet, when } from "../api";
import { Err } from "../ui";
import { unmetText } from "./Firewall";
import { serviceName } from "./PolicyObjects";
import { Grant } from "./security";

type Side = { named: number; meet: number; short: { device: string; name: string; unmet: Unmet }[] };
type Impact = {
  label: string; at: number; before: number; after: number; affected: string[]; gain: string[]; lose: string[];
  changes: { from: string; to: string; before: Grant[] | null; after: Grant[] | null }[];
  quarantine: { name: string; before: string | null; after: string | null }[];
  sides: { source: Side; destination: Side } | null;
};
const format = (g: Grant[] | null) =>
  g?.map((x) => x.net + " · " + x.ports.map(serviceName).join(", ") + (x.until ? " until " + when(x.until) : "")).join(" / ") || "Blocked";
const devices = (n: number) => n + (n === 1 ? " device" : " devices");
const list = (names: string[]) => names.slice(0, 5).join(", ") + (names.length > 5 ? " and " + (names.length - 5) + " more" : "");

function SideLine({ label, side, net }: { label: string; side: Side; net: (id: string) => string }) {
  if (!side.named) return <p>{label}: no enrolled device yet.</p>;
  if (!side.short.length) return <p>{label}: {devices(side.named)}.</p>;
  return (
    <details>
      <summary>{label}: {side.meet} of {devices(side.named)} {side.meet === 1 ? "meets" : "meet"} the conditions</summary>
      <ul>{side.short.map((d) => <li key={d.device}><strong>{d.name}</strong>: {unmetText(d.unmet, net)}</li>)}</ul>
    </details>
  );
}

/**
 * Read-only "what would change" for rule drafts, a quarantine or a newly required check. Nothing is saved.
 * `live` keeps it up to date while the draft changes instead of waiting for the button.
 */
export function DraftPreview({ scenario, disabled = false, live = false, net = (id) => id }: {
  scenario: object; disabled?: boolean; live?: boolean; net?: (id: string) => string;
}) {
  const key = JSON.stringify(scenario);
  const [result, set] = useState<{ key: string; impact: Impact } | null>(null);
  const [error, setErr] = useState<string | null>(null);
  const [busy, wait] = useState(false);
  const [asked, ask] = useState("");
  const wanted = !disabled && (live || asked === key);
  useEffect(() => {
    if (!wanted) { wait(false); return; }
    let stale = false;
    wait(true);
    // a draft being typed settles first
    const timer = window.setTimeout(async () => {
      try {
        const impact = await api.post<Impact>("/security/simulate", JSON.parse(key));
        if (!stale) { set({ key, impact }); setErr(null); }
      } catch (e) {
        if (!stale) setErr((e as Error).message);
      } finally {
        if (!stale) { wait(false); ask(""); }
      }
    }, live ? 400 : 0);
    return () => { stale = true; window.clearTimeout(timer); };
  }, [key, wanted, live]);
  // while a changed draft is worked out, the previous answer stays, marked as such
  const r = disabled || (!live && result?.key !== key) ? null : result?.impact;
  return (
    <div className="preview" aria-busy={busy}>
      <div className="line">
        {live ? <h3>If you save this now</h3>
          : <button type="button" className="ghost" disabled={busy || disabled} onClick={() => ask(key)}>{busy ? "Calculating…" : "Preview impact"}</button>}
        <span className="muted small">{live && disabled ? "Complete the rule to see who is affected." : live && busy ? "Calculating…" : "Nothing is saved. Uses current members, schedules, MFA and health."}</span>
      </div>
      <Err msg={error} />
      {r && <div aria-live="polite" className={r && result?.key !== key ? "stale" : undefined}>
        {!live && <div className="line"><h3>{r.label}</h3><small>{when(r.at)}</small></div>}
        <div className="figures">
          <div><strong>{r.affected.length}</strong>Affected devices</div>
          <div title={r.gain.join(", ")}><strong>{r.gain.length}</strong>Gain access</div>
          <div title={r.lose.join(", ")}><strong>{r.lose.length}</strong>Lose access</div>
        </div>
        {!r.affected.length && <p>No change to who can reach whom now.</p>}
        {!!r.gain.length && <p><span className="good">Gain:</span> {list(r.gain)}</p>}
        {!!r.lose.length && <p><span className="bad">Lose:</span> {list(r.lose)}</p>}
        {r.sides && <>
          <SideLine label="Sources" side={r.sides.source} net={net} />
          {!!r.sides.destination.short.length && <SideLine label="Destinations" side={r.sides.destination} net={net} />}
        </>}
        {r.quarantine.map((q, i) => <div key={i} className="note">{q.name} · {q.before || "Unrestricted by quarantine"} → {q.after || "Released"}</div>)}
        {!!r.changes.length && <details open={!live || undefined}>
          <summary>{r.changes.length} changed {r.changes.length === 1 ? "connection" : "connections"}</summary>
          <div className="table-wrap"><table>
            <thead><tr><th>From</th><th>To</th><th>Current</th><th>Proposed</th></tr></thead>
            <tbody>{r.changes.map((d, i) => <tr key={i}><td>{d.from}</td><td>{d.to}</td><td>{format(d.before)}</td><td><span className={d.after ? "good" : "bad"}>{format(d.after)}</span></td></tr>)}</tbody>
          </table></div>
        </details>}
      </div>}
    </div>
  );
}
