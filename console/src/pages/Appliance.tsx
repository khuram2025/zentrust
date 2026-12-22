import { useEffect, useRef } from "react";
import { api } from "../api";
import { Err, Page, useLoad } from "../ui";
import { useLocation } from "../nav";
import CloudSettings from "./CloudSettings";
import FirstStart from "./FirstStart";
import { InterfacesPanel } from "./Gateway";
import Routing, { type NetworkReport } from "./Routing";

interface Report {
  network?: NetworkReport;
  ha?: { role: string; state?: string; lag?: number | null };
  tpm?: boolean;
  time: number;
  os: string;
  kernel: string;
  version: string;
  release: string;
  channel: string;
  packages: number;
  available: number;
  reboot: boolean;
  backup: number;
  free: number;
  checks: Record<string, boolean>;
}

/** System, Appliance: the machine's health, the controller on it and its network ports, each once. */
export default function Appliance({ owner }: { owner: boolean }) {
  const { data, error, reload } = useLoad(() =>
    api.get<{ available: boolean; report?: Report }>("/v1/appliance"));
  useEffect(() => {
    const timer = window.setInterval(reload, 30000);
    return () => window.clearInterval(timer);
  }, [reload]);
  // a link to one part of the page scrolls to it once that part is there
  const part = useLocation().params.get("section");
  const ports = useRef<HTMLDivElement>(null), controller = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = part === "interfaces" ? ports.current : part === "controller" ? controller.current : null;
    if (!el) return;
    // what loads above moves the part down: follow it for a few seconds, or until the person takes over
    const over = new AbortController();
    const seen = new ResizeObserver(() => el.scrollIntoView({ block: "start" }));
    [...(el.parentElement?.children ?? [])].forEach((x) => seen.observe(x));
    const stop = () => { seen.disconnect(); over.abort(); };
    for (const kind of ["wheel", "pointerdown", "keydown"]) window.addEventListener(kind, stop, { signal: over.signal, passive: true });
    const timer = window.setTimeout(stop, 4000);
    return () => { window.clearTimeout(timer); stop(); };
  }, [part, !!data]);
  const r = data?.report;
  const stale = r && Math.abs(Date.now() / 1000 - r.time) > 180;
  const checks = Object.entries(r?.checks ?? {}).sort((a, b) => Number(a[1]) - Number(b[1]));
  const failed = checks.filter(([, ok]) => !ok).length;
  return <Page title="Appliance">
    <Err msg={error} />
    {data && !data.available && <p className="muted">This controller does not report on the machine it runs on. An appliance does; on one, check the ZenTrust health timer.</p>}
    {owner && <FirstStart />}
    {r && <div className="stack">
      {(stale || error) && <p role="alert">This report may be out of date. Check the appliance before maintenance.</p>}
      <section className="figures" aria-label="System summary">
        <article>Controller<strong>{r.version}</strong>{r.channel} · {r.release} · <a href="/system?tab=updates">Updates</a></article>
        <article>Operating system<strong>{r.available < 0 ? "Unknown" : r.available + (r.available === 1 ? " package" : " packages") + " to update"}</strong>{r.os} · Kernel {r.kernel} · {r.reboot ? "Restart required" : "No restart pending"}</article>
        <article>Free storage<strong>{(r.free / 1073741824).toFixed(1)} GiB</strong>System volume</article>
        <article>Last local backup<strong>{r.backup ? new Date(r.backup * 1000).toLocaleDateString() : "None"}</strong>{r.backup ? new Date(r.backup * 1000).toLocaleTimeString() : "Check backup schedule"}</article>
      </section>
      {r.ha && <div className="card facts-line">
        <strong>{r.ha.role}</strong>
        {r.ha.state && <span className={r.ha.state === "streaming" ? "badge approved" : "badge pending"}>
          Replication {r.ha.state}
        </span>}
        {r.ha.lag != null && <span>Replay lag {r.ha.lag.toLocaleString()} bytes</span>}
        <span>TPM {r.tpm ? "present" : "absent"}</span>
      </div>}
      <details className="card" open={failed > 0}>
        <summary>Security and availability · {failed ? failed + (failed === 1 ? " check needs" : " checks need") + " attention" : "all " + checks.length + " checks passed"}</summary>
        <table><thead><tr><th>Control</th><th>Last observation</th></tr></thead>
          <tbody>{checks.map(([name, ok]) => <tr key={name}><td>{name}</td>
            <td><span className={ok ? "badge approved" : "badge pending"}>{ok ? "Passed" : "Needs attention"}</span></td></tr>)}</tbody>
        </table>
      </details>
      {/* only a high-availability pair routes through transit ports; a single appliance's ports are listed below */}
      {r.network?.configured && <Routing net={r.network} primary={r.ha?.role === "Primary"} />}
      <p className="caveat">Checked {new Date(r.time * 1000).toLocaleString()}. Package counts include Ubuntu updates outside the approved Zentryc release channel.</p>
    </div>}
    {owner && r && <div ref={controller} id="controller" className="stack"><CloudSettings tab="controller" /></div>}
    {owner && r && <div ref={ports} id="interfaces" className="stack"><InterfacesPanel /></div>}
    {!owner && r && <p className="muted">Owners also see the controller's registration and the appliance's network ports here.</p>}
  </Page>;
}
