import { useState } from "react";
import { api, AuditEntry, when } from "../api";
import { Err, Page, useLoad } from "../ui";

export default function Audit() {
  const { data, error } = useLoad(() => api.get<AuditEntry[]>("/audit?limit=200"));
  const [check, setCheck] = useState<string | null>(null);
  const verify = async () => {
    const r = await api.get<{ entries: number; broken_at: number | null }>("/audit/verify");
    setCheck(r.broken_at === null ? `Intact: all ${r.entries} entries chain correctly.` : `Broken at entry ${r.broken_at}: the trail was altered.`);
  };
  return (
    <Page title="Audit trail" actions={<button onClick={verify}>Verify chain</button>}>
      <p className="muted">Every change and sign-in, in a hash chain: altering or deleting any entry breaks every hash after it.</p>
      {check && <div className={check.startsWith("Intact") ? "ok" : "error"}>{check}</div>}
      <Err msg={error} />
      <table className="compact">
        <thead><tr><th>#</th><th>When</th><th>Who</th><th>What</th><th>Target</th><th>Detail</th></tr></thead>
        <tbody>
          {(data ?? []).map((e) => (
            <tr key={e.seq}>
              <td>{e.seq}</td>
              <td>{when(e.at)}</td>
              <td>{e.actor}</td>
              <td><code>{e.action}</code></td>
              <td className="small">{e.target}</td>
              <td className="small mono">{JSON.stringify(e.detail)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Page>
  );
}
