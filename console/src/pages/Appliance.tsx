import { useEffect } from "react";
import { api } from "../api";
import { Err, Page, useLoad } from "../ui";
import "./Appliance.css";
import FirstStart from "./FirstStart";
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

export default function Appliance() {
  const { data, error, reload } = useLoad(() =>
    api.get<{ available: boolean; report?: Report }>("/v1/appliance"));
  useEffect(() => {
    const timer = window.setInterval(reload, 30000);
    return () => window.clearInterval(timer);
  }, [reload]);
  const r = data?.report;
  const stale = r && Math.abs(Date.now() / 1000 - r.time) > 180;
  const checks = Object.entries(r?.checks ?? {}).sort((a,b) => Number(a[1]) - Number(b[1]));
  return <Page title="Status" actions={<button onClick={reload}>Refresh</button>}>
    <Err msg={error} />
    {data && !data.available && <p>System monitoring is unavailable. Check the ZenTrust health timer on this controller.</p>}
    {r && <div className="zt-system">
      <FirstStart/>
      <div className="zt-stamp"><strong>{r.os}</strong> · Kernel {r.kernel} · Sampled {new Date(r.time*1000).toLocaleString()}</div>
      {(stale || error) && <p role="alert">This report may be out of date. Check the appliance before maintenance.</p>}
      <section aria-label="System summary">
        <article>Controller<strong>{r.version}</strong>{r.channel} · {r.release}</article>
        <article>OS packages<strong>{r.available < 0 ? "Unknown" : r.available + " upgradable"}</strong>{r.packages} installed · {r.reboot ? "Restart required" : "No restart pending"}</article>
        <article>Free storage<strong>{(r.free/1073741824).toFixed(1)} GiB</strong>System volume</article>
        <article>Last local backup<strong>{r.backup ? new Date(r.backup*1000).toLocaleDateString() : "None"}</strong>{r.backup ? new Date(r.backup*1000).toLocaleTimeString() : "Check backup schedule"}</article>
      </section>
      {r.ha && <div className="zt-ha">
        <strong>{r.ha.role}</strong>
        {r.ha.state && <span className={r.ha.state === "streaming" ? "badge approved" : "badge pending"}>
          Replication {r.ha.state}
        </span>}
        {r.ha.lag != null && <span>Replay lag {r.ha.lag.toLocaleString()} bytes</span>}
        <span>TPM {r.tpm ? "present" : "absent"}</span>
      </div>}
      {r.network && <Routing net={r.network} primary={r.ha?.role === "Primary"} />}
      <div className="zt-tools"><h2>Software updates</h2>
        <a href="/system?tab=updates">Check, back up and install in System · Updates</a>
      </div>
      <h2>Security and availability <small>{checks.filter(([,ok]) => ok).length} of {checks.length} passed</small></h2>
      <table><thead><tr><th>Control</th><th>Last observation</th></tr></thead>
        <tbody>{checks.map(([name,ok]) => <tr key={name}><td>{name}</td>
          <td><span className={ok ? "badge approved" : "badge pending"}>{ok ? "Passed" : "Needs attention"}</span></td></tr>)}</tbody>
      </table>
      <p>Ubuntu package counts include updates outside the approved Zentryc release channel.</p>
    </div>}
  </Page>;
}
