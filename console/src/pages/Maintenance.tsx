import { useEffect, useState } from "react";
import { api, type Me } from "../api";
import { Err, useLoad } from "../ui";

type Offer = {
  package: string; version: string; installed: string; available: boolean;
  sha256: string; standby_safe: boolean; expires: number; database_upgrade?: boolean;
};
type Job = {
  directory?: { cloud?: boolean; connected: boolean };
  managed?: { enrolled: boolean };
  state: string; message?: string; backup?: string; backup_time?: number;
  time?: number; ha?: boolean; last_core_sequence?: number; last_os_sequence?: number; core?: Offer; os?: Offer;
  interfaces?: { name: string; up: boolean; addresses: string[]; role: string }[];
};
const route = "/v1/appliance/maintenance";

export default function Maintenance({ refresh }: { refresh: () => void }) {
  const { data: me } = useLoad(() => api.get<Me>("/me"));
  return <>
    <div className="line"><h2>Software updates</h2>
      <a href="https://zentryc.com/ota/zentrust/manual/" target="_blank" rel="noreferrer">Installation &amp; HA guide ↗</a>
    </div>
    {me?.role === "owner" && (me.mfa_ok || (!me.mfa_required && !me.totp_enabled)) ?
      <Updates refresh={refresh} /> : <p>Sign in as an owner to manage updates.</p>}
  </>;
}

function Updates({ refresh }: { refresh: () => void }) {
  const { data: job, error, reload } = useLoad(() => api.get<Job>(route));
  const [verified, setVerified] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [confirm, setConfirm] = useState("");
  const busy = pending || job?.state === "busy";
  const queued = job?.state === "queued";
  const fresh = job?.backup && Date.now()/1000 - (job.backup_time || 0) < 3600;
  useEffect(() => {
    if (job?.state === "complete" || job?.state === "ready") refresh();
    const t = setInterval(reload, busy ? 2000 : 30000);
    return () => clearInterval(t);
  }, [busy, job?.state, refresh, reload]);

  async function run(action: string, release?: string) {
    setPending(true); setProblem(null); setConfirm("");
    if (action === "backup") setVerified("");
    try {
      await api.post(route, release ? { action, release, backup: verified } : { action });
      reload();
    } catch (e) { setProblem((e as Error).message); }
    finally { setPending(false); }
  }
  async function verify(file?: File) {
    setVerified(""); setProblem(null);
    if (!file) return;
    try {
      if (file.size > 64 * 1024 * 1024) throw Error("File too large.");
      const bytes = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
      const hash = Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2,"0")).join("");
      if (hash !== job?.backup) throw Error("Select the most recent encrypted backup from this appliance.");
      setVerified(hash);
    } catch(e) { setProblem((e as Error).message); }
  }

  return <div className="stack">
    <div className="line">
      {job?.directory && !job.managed?.enrolled ? <strong>{job.directory.cloud?"Check cloud connectivity and license to enable updates.":"Enable signed OTA in Managed services."}</strong> : <button disabled={busy} onClick={() => run("check")}>Check for updates</button>}
      <span role={job?.state === "failed" ? "alert" : "status"}>{job?.message || "Check Zentryc for signed releases."}</span>
    </div>
    <Err msg={problem || error} />
    {job?.time && <p>Last action {new Date(job.time*1000).toLocaleString()}
      {job.last_core_sequence != null && <> · Core sequence {job.last_core_sequence} · OS sequence {job.last_os_sequence || "—"}</>}
    </p>}
    <div className="line">
      <button disabled={busy || queued} onClick={() => run("backup")}>Create encrypted backup</button>
      {fresh && <>
        <a href="/api/v1/appliance/backup" download>Download backup</a>
        <label>Verify saved copy <input type="file" disabled={busy || queued} onChange={e => verify(e.target.files?.[0])} /></label>
        {verified === job.backup && <span className="badge approved">Copy verified</span>}
      </>}
    </div>
    <p>Before installing, save the backup off the appliance and select it for local verification within one hour. Keep the recovery passphrase separately.</p>
    {job?.ha && <p>HA requires an external coordinator. The primary stages a signed core release for the standby. Schedule OS maintenance separately.</p>}
    <section className="figures" aria-label="Release offers">
      {(["core","os"] as const).map(k => {
        const o = job?.[k];
        const allowed = fresh && verified === job?.backup && !busy && !queued && !error &&
          (!job?.ha || (k === "core" && o?.standby_safe)) && o && o.expires*1000 > Date.now();
        return <article key={k}>
          {k === "core" ? "ZenTrust core" : "Ubuntu OS"}
          <strong>{o?.version || (job?.interfaces ? "No release offered" : "Awaiting check")}</strong>
          {o && <>
            <p>{o.package} · Installed {o.installed}</p>
            {o.available ? <>
              {o.database_upgrade && <p role="note">This release upgrades the database. Once installed, the previous version cannot be put back automatically; going back means restoring the backup you save now.</p>}
              <details><summary>Release details</summary>SHA-256 <code>{o.sha256}</code><p>Expires {new Date(o.expires*1000).toLocaleString()}</p></details>
              {confirm === o.sha256 ? <div role="group" aria-label="Confirm update">
                <p>{job?.ha ? "Queue a rolling update" : "Service may briefly restart"}. Proceed with {o.version}?</p>
                <button disabled={!allowed} onClick={() => run("install-"+k, o.sha256)}>Confirm {o.version}</button>
                <button className="ghost" onClick={() => setConfirm("")}>Cancel</button>
              </div> : <button disabled={!allowed} onClick={() => setConfirm(o.sha256)}>
                {job?.ha && k === "core" ? "Stage HA update" : k === "core" ? "Install core" : "Install OS package"}
              </button>}
            </> : <span className="badge approved">Current or newer</span>}
          </>}
        </article>;
      })}
    </section>
  </div>;
}
