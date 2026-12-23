import { RecordTable } from "../recordTable";
import { useState } from "react";
import { api } from "../api";
import { act, Badge, Err, Page, useLoad } from "../ui";

interface LockDevice {
  id: string;
  name: string;
  wg_key: string;
  disco_key: string;
  signed: boolean;
}

interface LockData {
  enabled: boolean;
  state: { version: number; keys: string[] } | null;
  chain: unknown[];
  devices: LockDevice[];
}

export default function NetworkLock({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<LockData>("/lock"));
  const [err, setErr] = useState<string | null>(null);
  const [paste, setPaste] = useState("");
  const run = act(setErr, () => {
    setPaste("");
    reload();
  });

  const download = () => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "zentrust-lock.json";
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const upload = () =>
    run(async () => {
      const body = JSON.parse(paste);
      // an array is a batch of device signatures; an object is a lock update
      await (Array.isArray(body) ? api.post("/lock/signatures", body) : api.post("/lock/updates", body));
    });

  const unsigned = (data?.devices ?? []).filter((d) => !d.signed);

  return (
    <Page title="Network lock" actions={data && <button className="ghost" onClick={download}>Download lock file</button>}>
      <p className="muted">
        With the network lock on, devices accept a peer only if an administrator signed it with a lock key. Lock keys stay on
        administrators' machines, never on this appliance, so even a compromised appliance cannot add a device. Use the{" "}
        <code>zt-lock</code> tool: <code>zt-lock init</code> starts the lock, <code>zt-lock sign --all-unsigned</code> signs devices
        from the downloaded lock file, and <code>zt-lock update</code> changes the trusted keys or lifts the lock. Paste what it prints
        below.
      </p>
      <Err msg={error ?? err} />
      {data && (
        <div className="card">
          <p>
            {data.enabled ? <Badge kind="approved">on</Badge> : <Badge kind="sel">off</Badge>}{" "}
            {data.state ? `version ${data.state.version}, ${data.state.keys.length} trusted key(s)` : "never set up"}
          </p>
          {data.state?.keys.map((k) => (
            <div key={k} className="mono small">{k}</div>
          ))}
        </div>
      )}
      {data?.enabled && unsigned.length > 0 && (
        <div className="error">
          {unsigned.length} approved device(s) are not signed, so no other device accepts them: {unsigned.map((d) => d.name).join(", ")}.
        </div>
      )}
      <h2>Devices</h2>
      <RecordTable id="network-lock" label="Network signatures">
        <thead><tr><th>Device</th><th>WireGuard key</th><th>Signature</th></tr></thead>
        <tbody>
          {(data?.devices ?? []).map((d) => (
            <tr key={d.id}>
              <td>{d.name}</td>
              <td className="mono small">{d.wg_key}</td>
              <td>{!data?.enabled ? <span className="muted">not needed</span> : d.signed ? <Badge kind="approved">signed</Badge> : <Badge kind="pending">unsigned</Badge>}</td>
            </tr>
          ))}
        </tbody>
      </RecordTable>
      {canEdit && (
        <>
          <h2>Upload from zt-lock</h2>
          <textarea rows={8} style={{ width: "100%", fontFamily: "monospace" }} value={paste} placeholder="Paste a lock update or device signatures (JSON)" onChange={(e) => setPaste(e.target.value)} />
          <p><button disabled={!paste.trim()} onClick={upload}>Upload</button></p>
        </>
      )}
    </Page>
  );
}
