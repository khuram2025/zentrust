import { RecordTable } from "../recordTable";
import { useState } from "react";
import { api, Device, when } from "../api";
import { WindowsDownload } from "./Devices";
import { AccessBadge, accessText } from "./DeviceAccess";
import { cameFrom } from "../words";
import { act, Badge, Err, Page, useLoad } from "../ui";

interface Pending {
  code: string;
  name: string;
  os: string;
  from: string;
  created_at: number;
  expires_at: number;
}

export default function MyDevices() {
  const { data, error, reload } = useLoad(() => api.get<Device[]>("/me/devices"));
  const [code, setCode] = useState("");
  const [pending, setPending] = useState<Pending | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr);

  const look = () =>
    run(async () => {
      setDone(null);
      setPending(await api.get<Pending>(`/me/enrol/${encodeURIComponent(code.trim())}`));
    });
  const approve = (p: Pending) =>
    run(async () => {
      const r = await api.post<{ ip: string; pending_approval: boolean }>(`/me/enrol/${p.code}/approve`);
      setPending(null);
      setCode("");
      setDone(
        r.pending_approval
          ? `${p.name} is added and waits for an administrator to approve it.`
          : `${p.name} is added with address ${r.ip}. It connects within a few seconds.`,
      );
      reload();
    });
  const renew = (d: Device) =>
    run(async () => {
      const r = await api.post<{ access_until: number | null }>(`/me/devices/${d.id}/renew`);
      setDone(`${d.name} keeps its access${r.access_until ? " until " + when(r.access_until) : ""}.`);
      reload();
    });
  const deny = (p: Pending) =>
    run(async () => {
      await api.post(`/me/enrol/${p.code}/deny`);
      setPending(null);
      setCode("");
      setDone("Refused. That device was not added.");
    });

  return (
    <Page title="My devices">
      <div className="card">
        <h3>Add a device</h3>
        <ol>
          <li>On a Windows PC, install Windows Connect. <WindowsDownload /></li>
          <li>Open it and enter the network ID or invitation from your administrator. The device then waits for approval.</li>
        </ol>
        <p className="muted">
          On Linux, run <code>zt-node enrol</code> with the controller address and pin your administrator gave you. It shows a
          code like <code>ABCD-EFGH</code>. Enter that code here:
        </p>
        <form className="row" onSubmit={(e) => { e.preventDefault(); look(); }}>
          <input aria-label="code from the device" placeholder="ABCD-EFGH" value={code} onChange={(e) => setCode(e.target.value.toUpperCase())} />
          <button disabled={code.replace(/[^A-Za-z0-9]/g, "").length !== 8}>Look up</button>
        </form>
        {pending && (
          <div className="confirm">
            <p>
              Add <strong>{pending.name}</strong> ({pending.os}) to your devices? It asked from {cameFrom(pending.from)} at{" "}
              {when(pending.created_at)}. Only say yes if this is the device in front of you.
            </p>
            <div className="row">
              <button onClick={() => approve(pending)}>Yes, add it</button>
              <button className="danger" onClick={() => deny(pending)}>No, refuse</button>
            </div>
          </div>
        )}
        {done && <div className="ok">{done}</div>}
        <Err msg={err} />
      </div>
      <Err msg={error} />
      <RecordTable id="my-devices" label="My devices">
        <thead><tr><th>Name</th><th>Access</th><th>State</th><th>Address</th><th>Last seen</th></tr></thead>
        <tbody>
          {(data ?? []).map((d) => (
            <tr key={d.id}>
              <td><span className={d.online ? "dot on" : "dot"} /> {d.name}{d.dns_name && <div className="muted small">{d.dns_name}</div>}</td>
              <td><AccessBadge d={d} />{!d.access_ended && <div className="muted small">{accessText(d)}</div>}
                {d.access_until && d.state !== "revoked" && <button className={d.access_ended ? undefined : "link"} onClick={() => renew(d)}>Renew</button>}</td>
              <td>
                <Badge kind={d.state}>{d.state}</Badge> {d.quarantine && <Badge kind="revoked">quarantined: {d.quarantine}</Badge>}
              </td>
              <td><code>{d.ip}</code></td>
              <td>{d.online ? "now" : when(d.last_seen)}</td>
            </tr>
          ))}
        </tbody>
      </RecordTable>
    </Page>
  );
}
