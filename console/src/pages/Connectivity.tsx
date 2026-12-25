// How devices reach the controller: the counts, where they may look for it, and one device's connection.
import { FormEvent, ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { Connectivity, Device, DirectAccess, readConnectivity, saveDirectAccess, when } from "../api";
import { useLive } from "../live";
import { Badge, confirmAction, Err } from "../ui";
import { rtt } from "../words";
import { addressList, CONTROL_PATH, ControlLine, controlLine, dropped, mergeList, reachOf, routerText, withheldText } from "./controlPath";

export type Reading = {
  /** undefined until the first answer; null from a controller that does not say. */
  view: Connectivity | null | undefined;
  error: string | null;
  take: (v: Connectivity) => void;
};

/** The shared read. A device can change its path without going offline, which no live event tells: so also on a timer. */
export function useConnectivity(): Reading {
  const [view, setView] = useState<Connectivity | null>();
  const [error, setError] = useState<string | null>(null);
  // an answer asked for before a save must not bring the old settings back
  const saves = useRef(0);
  const read = useCallback(() => {
    const before = saves.current;
    readConnectivity()
      .then((v) => { if (saves.current === before) { setView(v); setError(null); } })
      .catch((e: Error) => setError(e.message));
  }, []);
  const take = useCallback((v: Connectivity) => { saves.current++; setView(v); setError(null); }, []);
  useEffect(read, [read]);
  useLive(["device_online", "device_offline"], read, 0);
  const older = view === null;
  useEffect(() => {
    if (older) return;
    const timer = window.setInterval(() => { if (!document.hidden) read(); }, 15000);
    return () => window.clearInterval(timer);
  }, [read, older]);
  return { view, error, take };
}

/** Says that what is shown is from before the last failed read. */
function Stale({ from }: { from: Reading }) {
  return from.error ? <Err msg={(from.view ? "This may be out of date. " : "") + from.error} /> : null;
}

/** Connected devices by the way they reach the controller now. */
export function DeviceConnections({ from }: { from: Reading }) {
  const { view } = from;
  if (view === null) return null;
  const r = view && reachOf(view);
  return (
    <section className="stack narrow" aria-label="Device connections">
      <h2>Device connections</h2>
      <Stale from={from} />
      {!r ? !from.error && <p className="muted" role="status">Loading how devices connect…</p> : <>
        <div className="figures">
          <a href="/devices?status=online">Connected devices<strong>{r.connected}</strong><span>Each counts once</span></a>
          <article>Private network<strong>{r.lan}</strong>Direct to the controller</article>
          <article>Public address<strong>{r.wan}</strong>Direct to the controller</article>
          <article>Gateways<strong>{r.gateway}</strong>Through any gateway</article>
        </div>
        <p className="caveat">How devices reach this controller now, as the controller sees it.{r.note && " " + r.note}
          {!!r.unknown && " The path of " + r.unknown + (r.unknown === 1 ? " device is" : " devices is") + " not known."}
          {" "}How they reach each other is under <a href="/monitor?tab=connections">Connections</a>.</p>
      </>}
    </section>
  );
}

const KIND: Record<string, string> = { lan: CONTROL_PATH.lan[1], wan: CONTROL_PATH.wan[1] };
type Draft = { lan?: boolean; router_port?: boolean; private?: string; public?: string; before?: DirectAccess };

/** The addresses at which devices look for the controller before they use a gateway. */
export function DirectAccessCard({ from, canEdit }: { from: Reading; canEdit: boolean }) {
  const [draft, setDraft] = useState<Draft>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const { view } = from;
  if (view === null) return null;
  if (!view) return from.error ? null : <section className="card narrow" id="direct"><h2>Direct access</h2><p className="muted" role="status">Loading…</p></section>;

  const s = view.settings;
  const text = { private: draft.private ?? s.private.join(", "), public: draft.public ?? s.public.join(", ") };
  const lan = draft.lan ?? s.lan, router = draft.router_port ?? s.router_port;
  const set = (d: Draft) => { setSaved(false); setError(null); setDraft({ before: s, ...draft, ...d }); };
  const changed = lan !== s.lan || router !== s.router_port || (["private", "public"] as const).some((k) => text[k].trim() !== s[k].join(", "));
  const off = !canEdit || busy;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!changed || busy) return;
    const change: Partial<DirectAccess> = {};
    if (draft.lan !== undefined) change.lan = draft.lan;
    if (draft.router_port !== undefined) change.router_port = draft.router_port;
    for (const k of ["private", "public"] as const) {
      if (draft[k] === undefined) continue;
      const { list, problem } = addressList(draft[k]);
      if (problem) return setError(problem);
      change[k] = list;
    }
    const added = (change.public ?? []).filter((a) => !(draft.before ?? s).public.includes(a) || !s.public.includes(a));
    if (added.length && !(await confirmAction({
      title: "Tell devices to use " + added.join(" and ") + "?",
      body: "Every approved device looks for the controller there, from any network. It works once you forward this port to the controller, and the port is then open to the internet. Approve only an address of your own.",
      action: added.length === 1 ? "Approve address" : "Approve addresses",
    }))) return;
    if (change.router_port && !s.router_port && !(await confirmAction({
      title: "Ask the router for a public port?",
      body: "The controller asks your router to forward a public port to its device port, and tells approved devices the address. That port is then open to the internet. Turn this off to give it back.",
      action: "Ask the router",
    }))) return;
    setBusy(true); setError(null);
    try {
      const before = draft.before ?? s;
      const merged = (k: "private" | "public", now: DirectAccess) => { const mine = change[k]; return mine ? mergeList(before[k], mine, now[k]) : now[k]; };
      from.take(await saveDirectAccess((now) => ({ ...now, ...change, private: merged("private", now), public: merged("public", now) })));
      setDraft({}); setSaved(true);
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }

  const told = view.endpoints, left = dropped(view), answer = routerText(view.router_port, s.router_port);
  const [why, fix] = view.withheld ? withheldText(view.withheld) : told.length ? [] : ["Devices are told no address.", ""];
  const field = (k: "private" | "public", label: string, example: string, help: string) => <label>{label}
    <input value={text[k]} disabled={off} placeholder={example} spellCheck={false} autoComplete="off"
      onChange={(e) => set({ [k]: e.target.value })} />
    <small>{help}</small></label>;
  return (
    <section className="card stack narrow" id="direct" aria-label="Direct access">
      <header><h2>Direct access</h2><Badge kind={told.length ? "approved" : view.withheld === "off" ? "" : "pending"}>{told.length ? told.length + (told.length === 1 ? " address" : " addresses") : view.withheld === "off" ? "Off" : "No address"}</Badge></header>
      <p>This only tells devices where to look for the controller first. The controller still proves itself with its pinned key and the device with its certificate, and the gateway stays available.
        {" "}{s.router_port ? "Nothing is opened in your firewall, and an address you add yourself still needs a port forward that you make in the router."
          : "Nothing is opened in your firewall or router: a public address works only after you forward its port to this controller."}</p>
      <div>
        <h3>Devices are told now</h3>
        {why ? <div className="note warn" role="status"><strong>{why}</strong> {fix}{view.withheld === "license_ended" && <> <a href="/system?tab=cloud&section=license">License</a></>}</div>
          : <dl className="pairs">{told.map((e) => <div key={e.addr}><dt>{KIND[e.kind] ?? CONTROL_PATH.unknown[1]}</dt><dd><code>{e.addr}</code></dd></div>)}</dl>}
        {!!left.length && <p className="caveat">Not told, because devices take only a few addresses: {left.join(", ")}. Remove one that is not needed.</p>}
      </div>
      <form className="settings" aria-label="Direct access settings" onSubmit={submit}>
        <label className="check"><input type="checkbox" checked={lan} disabled={off} onChange={(e) => set({ lan: e.target.checked })} />
          Private network: devices may use this controller's own private address</label>
        {field("private", "Extra private addresses", "10.9.0.5:8443", "Where the controller also answers, such as behind a site-to-site route. At most 2, each with its port.")}
        {field("public", "Approved public addresses", "198.51.100.7:8443", "Your own public address and the port you forward to the controller. At most 2.")}
        {s.router_port !== undefined && <label className="check"><input type="checkbox" checked={!!router} disabled={off} onChange={(e) => set({ router_port: e.target.checked })} />
          Ask the router for a public port (PCP, NAT-PMP or UPnP)</label>}
        {answer && <p className="caveat" role="status">{answer}</p>}
        <Err msg={error} />
        {canEdit ? <div className="row">
          <button disabled={!changed || busy}>{busy ? "Saving…" : "Save"}</button>
          {changed && <button type="button" className="ghost" disabled={busy} onClick={() => { setDraft({}); setError(null); }}>Undo</button>}
          {saved && !changed && <span className="ok" role="status">Saved.</span>}
        </div> : <p className="muted">Only owners change these settings.</p>}
      </form>
    </section>
  );
}

/** One device's path in a word or two, with the gateway and the latency under it. */
export function ControlText({ line }: { line: ControlLine }) {
  const more = [line.gateway, rtt(line.rtt_us)].filter(Boolean).join(" · ");
  return <span title={line.help}><Badge kind={line.badge}>{line.text}</Badge>{more && <span className="muted small"> {more}</span>}</span>;
}

/** One device's connection among other facts about it. What helps is told here, or on the page `more` leads to. */
export function ControlFact({ d, from, more }: { d: Device; from: Reading; more?: string }) {
  const line = from.view && controlLine(from.view, d);
  if (!line) return from.error ? "Unavailable" : "Loading…";
  return <><ControlText line={line} />
    {line.why && <div className="muted small">{line.why} {more ? <a href={more}>What helps</a> : line.fix}</div>}
    {from.error && <div className="muted small">This may be out of date.</div>}</>;
}

/** The device page's rows for its connection to the controller, apart from its paths to other devices. */
export function ControllerConnection({ d, from }: { d: Device; from: Reading }) {
  const line = from.view && controlLine(from.view, d);
  const rows: [string, ReactNode][] = !line ? [] : [
    ["Path", <Badge kind={line.badge}>{line.text}</Badge>],
    ...(line.gateway ? [["Gateway", line.gateway] as [string, ReactNode]] : []),
    ...(line.address ? [["Connects from", <code>{line.address}</code>] as [string, ReactNode]] : []),
    ...(line.rtt_us != null ? [["Latency", rtt(line.rtt_us)] as [string, ReactNode]] : []),
    ...(line.since ? [["Since", when(line.since)] as [string, ReactNode]] : []),
  ];
  return <>
    <h2>Controller connection</h2>
    <Stale from={from} />
    {!line ? !from.error && <p className="muted" role="status">{from.view === null ? "This controller does not say how devices reach it." : "Loading…"}</p> : <>
      <p className="caveat">{line.help} How it reaches other devices is under Paths.</p>
      <dl>{rows.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>
      {line.why && <div className="note">Why it uses a gateway: <strong>{line.why}</strong> {line.fix} <a href="/system?tab=cloud&section=direct">Direct access</a></div>}
      {line.note && <p className="caveat">{line.note}</p>}
    </>}
  </>;
}
