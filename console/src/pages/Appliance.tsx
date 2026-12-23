import { useEffect } from "react";
import { api, UpkeepItem } from "../api";
import { Badge, Err, Page, useLoad, useSection } from "../ui";
import { UPKEEP } from "../words";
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

const URGENCY = ["critical", "warning", "unknown", "ok"];

/** Backups, storage, the license and updates: how each is doing and what to do about it. */
function Upkeep({ items }: { items: UpkeepItem[] }) {
  const sorted = [...items].sort((a, b) => URGENCY.indexOf(a.state) - URGENCY.indexOf(b.state));
  return <section className="card" id="upkeep" aria-label="Maintenance">
    <h2>Maintenance</h2>
    <table><thead><tr><th>What</th><th>State</th><th>Details</th></tr></thead>
      <tbody>{sorted.map((i) => <tr key={i.id + i.text}>
        <td className="nowrap">{i.link.startsWith("/system?tab=appliance") ? i.name : <a href={i.link}>{i.name}</a>}</td>
        <td><Badge kind={UPKEEP[i.state][0]}>{UPKEEP[i.state][1]}</Badge></td>
        <td>{i.text}{i.fix && <div className="muted small">{i.fix}</div>}</td></tr>)}</tbody>
    </table>
    <p className="caveat">Owners choose who is told under <a href="/system?tab=integrations&section=notices">Notifications</a>.</p>
  </section>;
}

/** System, Appliance: the machine's health, the controller on it and its network ports, each once. */
export default function Appliance({ owner }: { owner: boolean }) {
  const { data, error, reload } = useLoad(() =>
    api.get<{ available: boolean; report?: Report; upkeep?: UpkeepItem[] }>("/v1/appliance"));
  useEffect(() => {
    const timer = window.setInterval(reload, 30000);
    return () => window.clearInterval(timer);
  }, [reload]);
  useSection(data);
  const r = data?.report;
  const stale = r && Math.abs(Date.now() / 1000 - r.time) > 180;
  const checks = Object.entries(r?.checks ?? {}).sort((a, b) => Number(a[1]) - Number(b[1]));
  const failed = checks.filter(([, ok]) => !ok).length;
  return <Page title="Appliance">
    <Err msg={error} />
    {data && !data.available && <p className="muted">This controller does not report on the machine it runs on. An appliance does; on one, check the ZenTrust health timer.</p>}
    {owner && <FirstStart />}
    {!!data?.upkeep?.length && <Upkeep items={data.upkeep} />}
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
    {owner && r && <div id="controller" className="stack"><CloudSettings tab="controller" /></div>}
    {owner && r && <div id="interfaces" className="stack"><InterfacesPanel /></div>}
    {!owner && r && <p className="muted">Owners also see the controller's registration and the appliance's network ports here.</p>}
  </Page>;
}
