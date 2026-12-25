import { RecordTable } from "../recordTable";
// System, Local access: which computers reach this appliance's console, SSH and ping. A change is tried on the
// running firewall for 90 seconds and saved only once this browser has connected again under the new rules.
import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api";
import { Icon } from "../icons";
import { Badge, Err, Page, RowMenu } from "../ui";

const PATH = "/v1/appliance/local-access";
const ANYWHERE = "0.0.0.0/0";
const SERVICES = [["https", "Console", "HTTPS 9443"], ["ssh", "SSH", "Port 22"], ["ping", "Ping", "ICMP echo"]] as const;

type Rule = { source: string; port: string; https: boolean; ssh: boolean; ping: boolean; enabled: boolean };
type View = {
  /** The rules in use: the saved ones, or the ones being tested. */
  rules: Rule[];
  ssh: boolean;
  ports: { name: string; up: boolean; addresses: string[] }[];
  source: string;
  via: string | null;
  revision: string;
  pending: boolean;
  remaining: number;
  /** This browser has connected again since the test began. */
  fresh: boolean;
  /** The test was started from this computer. */
  mine: boolean;
  last: { revision: string; result: "testing" | "confirmed" | "reverted" | "expired" | "failed"; time: number } | null;
  problem: string | null;
};
type Draft = { base: string; rules: Rule[] };

/** An IPv4 address or subnet as [first address, prefix length], or null. */
function subnet(text: string): [number, number] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(text.trim());
  if (!m) return null;
  const parts = m.slice(1, 5).map(Number), prefix = m[5] === undefined ? 32 : Number(m[5]);
  if (parts.some((n, i) => n > 255 || String(n) !== m[i + 1]) || prefix > 32) return null;
  return [parts.reduce((n, x) => n * 256 + x, 0), prefix];
}
const size = (prefix: number) => 2 ** (32 - prefix);
function covers(source: string, address: string) {
  const net = subnet(source), ip = subnet(address);
  return !!net && !!ip && ip[0] >= net[0] && ip[0] < net[0] + size(net[1]);
}
const same = (a: Rule[], b: Rule[]) => JSON.stringify(a) === JSON.stringify(b);
const where = (r: Rule) => (r.source === ANYWHERE ? "Any address" : r.source.replace(/\/32$/, ""));

export default function LocalAccess() {
  const [view, setView] = useState<View>();
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [draft, setDraft] = useState<Draft>();
  const [editing, edit] = useState<{ at: number | null; rule: Rule }>();
  const [busy, setBusy] = useState(false);
  // the test this page saw running, and when it ends by this browser's clock
  const [test, setTest] = useState<{ revision: string; ends: number }>();
  const [, tick] = useState(0);

  const watched = useRef("");
  const take = useCallback((v: View) => {
    setView(v);
    setError("");
    if (v.pending) {
      watched.current = v.revision;
      setTest({ revision: v.revision, ends: Date.now() + v.remaining * 1000 });
      return;
    }
    if (watched.current && v.last?.revision === watched.current) {
      if (v.last.result === "confirmed") { setNote("The rules are saved."); setDraft(undefined); }
      else setNote(v.last.result === "reverted" ? "Reverted. The saved rules are in use." : "The test was not confirmed in time. The saved rules are in use again.");
    }
    watched.current = "";
    setTest(undefined);
  }, []);

  // A blocked browser gets no answer at all, so every request has its own time limit.
  const read = useCallback(async () => {
    try { take(await api.get<View>(PATH, AbortSignal.timeout(4000))); }
    catch (e) { setError(e instanceof ApiError ? e.message : "The appliance did not answer."); }
  }, [take]);
  useEffect(() => {
    let live = true, timer = 0;
    const loop = async () => {
      await read();
      if (live) timer = window.setTimeout(loop, test ? 1000 : 15000);
    };
    loop();
    return () => { live = false; clearTimeout(timer); };
  }, [read, !!test]);
  useEffect(() => {
    if (!test) return;
    const timer = window.setInterval(() => tick((n) => n + 1), 500);
    return () => clearInterval(timer);
  }, [!!test]);

  async function send(action: "stage" | "confirm" | "revert", revision: string, rules?: Rule[]) {
    setBusy(true); setError(""); setNote("");
    try { take(await api.post<View>(PATH, { action, revision, rules })); }
    catch (e) {
      setError(e instanceof ApiError ? e.message : "The appliance did not answer. If the test began, the saved rules return within 90 seconds.");
      if (!(e instanceof ApiError)) await read();
    } finally { setBusy(false); }
  }

  if (!view) return <Page title="Local access"><Err msg={error || null} /></Page>;
  const rules = test ? view.rules : draft?.rules ?? view.rules;
  const left = test ? Math.max(0, Math.ceil((test.ends - Date.now()) / 1000)) : 0;
  const locked = busy || !!test || !!view.problem;
  const changed = !!draft && !same(draft.rules, view.rules);
  const update = (next: Rule[]) => { setNote(""); setDraft({ base: draft?.base ?? view.revision, rules: next }); };
  const replace = (at: number, rule: Rule) => update(rules.map((r, i) => (i === at ? rule : r)));
  const mine = (r: Rule) => covers(r.source, view.source) && (!r.port || !view.via || r.port === view.via);

  return <Page title="Local access" description="Which computers reach this appliance itself: the console, SSH and ping."
    actions={<button disabled={locked || rules.length >= 48} onClick={() => edit({ at: null, rule: { source: "", port: "", https: true, ssh: false, ping: true, enabled: true } })}>Add rule</button>}>
    {!test && <Err msg={error || null} />}
    {view.problem && <div className="note warn" role="alert">{view.problem}</div>}
    {test && <div className="note warn" role="status">
      <strong>{left ? `Testing these rules · ${left}s left` : "The test has ended · loading the saved rules"}</strong>
      <p>{error ? "This computer gets no answer under the tested rules. Wait, and the saved rules return on their own."
        : !view.mine ? "Another computer started this test and has to confirm it. You can revert it."
        : view.fresh ? "This computer connected again under the new rules. Keep them, or the saved rules return."
        : "Checking that this computer can connect again under the new rules…"}</p>
      <button disabled={busy || !!error || !view.fresh || left < 6} onClick={() => send("confirm", test.revision)}>Keep these rules</button>{" "}
      <button className="ghost" disabled={busy} onClick={() => send("revert", test.revision)}>Revert now</button>
    </div>}
    {!test && note && <div className="note" role="status">{note}</div>}
    {changed && !test && <div className="note" role="status">
      <strong>Changes not in use yet</strong>
      <p>They are tried for 90 seconds first. If this computer cannot connect again, or you do not confirm, the saved rules return on their own.</p>
      <button disabled={locked} onClick={() => send("stage", draft.base, draft.rules)}>{busy ? "Starting…" : "Test changes"}</button>{" "}
      <button className="ghost" disabled={busy} onClick={() => { setDraft(undefined); setError(""); }}>Discard</button>
    </div>}
    {(!view.problem || !!rules.length) && <RecordTable id="local-access" label="Local access">
      <thead><tr><th>From</th><th>Interface</th>{SERVICES.map(([k, label, port]) => <th key={k} title={port}>{label}</th>)}<th>Enabled</th><th /></tr></thead>
      <tbody>{rules.map((r, i) => {
        const name = where(r) + (r.port ? " on " + r.port : "");
        return <tr key={r.source + r.port} className={r.enabled ? "" : "disabled"}>
          <td>{where(r)} {mine(r) && <Badge kind="">You</Badge>}</td>
          <td>{r.port || "Any"}{r.port && !view.ports.some((p) => p.name === r.port) && <small> · not present</small>}</td>
          {SERVICES.map(([k]) => <td key={k}>{r[k] ? <Badge kind="approved">Allowed</Badge> : <span className="muted">—</span>}</td>)}
          <td><button type="button" className="switch" role="switch" aria-label={"Enable " + name} aria-checked={r.enabled} disabled={locked}
            onClick={() => replace(i, { ...r, enabled: !r.enabled })}><span /></button></td>
          <td className="row-actions">
            <button className="ghost" aria-label={"Edit " + name} disabled={locked} onClick={() => edit({ at: i, rule: r })}>Edit</button>
            {!locked && <RowMenu label={"More for " + name}><button className="danger" onClick={() => update(rules.filter((_, n) => n !== i))}>Delete</button></RowMenu>}
          </td>
        </tr>;
      })}</tbody>
    </RecordTable>}
    <p className="caveat">Everything not listed is blocked. Devices, relays, mesh traffic and routes do not use these rules and are not affected.
      You are connected from {view.source}{view.via && " through " + view.via}.{!view.ssh && " SSH was turned off at setup and stays off."} Connections that are already open stay open.</p>
    {editing && <RuleDrawer view={view} rule={editing.rule} isNew={editing.at === null}
      taken={rules.filter((_, i) => i !== editing.at)} close={() => edit(undefined)}
      save={(rule) => { if (editing.at === null) update([...rules, rule]); else replace(editing.at, rule); edit(undefined); }} />}
  </Page>;
}

function RuleDrawer({ view, rule, isNew, taken, save, close }: {
  view: View; rule: Rule; isNew: boolean; taken: Rule[]; save: (r: Rule) => void; close: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { const el = dialog.current!; el.showModal(); return () => el.close(); }, []);
  const [r, set] = useState(rule);
  const [error, setError] = useState("");
  const missing = r.port && !view.ports.some((p) => p.name === r.port);
  function submit(e: FormEvent) {
    e.preventDefault();
    const net = subnet(r.source);
    if (!net) return setError("Enter an IPv4 address or subnet, such as 192.168.50.0/24.");
    if (net[0] % size(net[1])) return setError("The subnet does not start at that address. Use its first address, such as 192.168.50.0/24.");
    if (!r.https && !r.ssh && !r.ping) return setError("Select at least one service.");
    const source = r.source.trim() + (r.source.includes("/") ? "" : "/32");
    if (taken.some((t) => t.source === source && t.port === r.port)) return setError("There is already a rule for this source and interface.");
    save({ ...r, source });
  }
  return <dialog ref={dialog} className="drawer" aria-label={isNew ? "Add local access rule" : "Edit local access rule"} onCancel={(e) => { e.preventDefault(); close(); }}>
    <form onSubmit={submit}>
      <header><div><small>Local access</small><h2>{isNew ? "Add rule" : "Edit rule"}</h2></div>
        <button type="button" className="x" aria-label="Close editor" onClick={close}><Icon name="close" size={16} /></button></header>
      <div className="dialog-body">
        <label>From (IPv4 address or subnet)
          <input required autoFocus maxLength={18} placeholder="192.168.50.0/24" value={r.source} onChange={(e) => set({ ...r, source: e.target.value })} /></label>
        <p><button type="button" className="ghost" onClick={() => set({ ...r, source: view.source })}>Use this computer ({view.source})</button></p>
        <label>Interface
          <select value={r.port} onChange={(e) => set({ ...r, port: e.target.value })}>
            <option value="">Any interface</option>
            {view.ports.map((p) => <option key={p.name} value={p.name}>{p.name}{p.addresses.length ? " · " + p.addresses.join(", ") : ""}</option>)}
            {missing && <option value={r.port}>{r.port} · not present</option>}
          </select></label>
        <h3>Allowed services</h3>
        {SERVICES.map(([k, label, port]) => <label key={k} className="check">
          <input type="checkbox" checked={r[k]} disabled={k === "ssh" && !view.ssh} onChange={(e) => set({ ...r, [k]: e.target.checked })} />
          {label} <small className="muted">{k === "ssh" && !view.ssh ? "Turned off at setup" : port}</small></label>)}
        <div className="line"><strong>Enabled</strong><button type="button" className="switch" role="switch" aria-label="Enabled" aria-checked={r.enabled} onClick={() => set({ ...r, enabled: !r.enabled })}><span /></button></div>
        <p>The console and SSH accept private addresses only. To allow ping from everywhere, use {ANYWHERE}.</p>
        <Err msg={error || null} />
      </div>
      <footer><button type="button" className="ghost" onClick={close}>Cancel</button><button type="submit">{isNew ? "Add to changes" : "Update"}</button></footer>
    </form>
  </dialog>;
}
