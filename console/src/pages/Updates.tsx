import { useEffect, useState } from "react";
import { api, when } from "../api";
import { act, Badge, confirmAction, Err, Page, useLoad } from "../ui";

interface Release {
  sha256: string;
  product: string;
  platform: string;
  version: string;
  kind: string;
  file_name: string;
  size: number;
  offered: boolean;
  created_at: number;
}

export interface Client {
  id: string;
  name: string;
  ip: string;
  version: string;
  connection: null | {
    enabled: boolean;
    last: null | { request: string; at: number; status: string | null };
  };
}

const messages: Record<string, string> = {
  checking: "Checking zentryc.com",
  current: "Up to date",
  available: "Awaiting local approval",
  installing: "Installing",
  failed: "Check failed. Verify portal access and retry.",
  restricted: "Blocked by local settings",
  restart_pending: "Restart pending",
};

export function status(client: Client) {
  if (!client.connection) return "Offline";
  if (!client.connection.enabled) return "Requires Connect 0.0.46 or later";
  const last = client.connection.last;
  if (!last) return "Ready";
  if ((!last.status || ["checking", "installing"].includes(last.status)) && Date.now() / 1000 - last.at > 300) return "No final result";
  return last.status ? messages[last.status] ?? "Unknown" : "Request sent";
}

interface Data {
  clients: Client[];
  updates: Release[];
  accepts_updates: boolean;
  running: { platform: string; version: string; devices: number }[];
}

export default function Updates({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<Data>("/updates"));
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, reload);
  const [sending, setSending] = useState("");
  useEffect(() => {
    const timer = window.setInterval(reload, 5000);
    return () => window.clearInterval(timer);
  }, [reload]);
  async function update(client: Client) {
    if (!await confirmAction({
      title: `Update ${client.name}?`,
      body: `${client.name} (${client.ip}) is asked to update from zentryc.com. A new release may briefly disconnect this device.`,
      action: "Update",
    })) return;
    setSending(client.id);
    try {
      await run(() => api.post("/updates/portal/" + client.id));
    } finally {
      setSending("");
    }
  }
  return (
    <Page title="Client updates">
      <h2>Windows Connect</h2>
      <p>Choose a device to check the <a href="https://zentryc.com/ota/zentrust/" target="_blank" rel="noreferrer">Zentryc release portal</a>.
        The client verifies the latest signed release and installs it if automatic updates are enabled.
        Otherwise, the user can approve it in Connect. Windows restarts require a scheduled time.</p>
      <Err msg={error ?? err} />
      {data && data.clients.length === 0 && <p className="muted">No approved Windows clients.</p>}
      {data && data.clients.length > 0 && <div style={{overflowX:"auto"}}>
        <table>
          <thead><tr><th>Device</th><th>Installed</th><th>Update status</th><th>Last request</th><th>Action</th></tr></thead>
          <tbody>{data.clients.map((c) => {
            const last = c.connection?.last;
            const cooldown = last && Date.now()/1000 - last.at < 60;
            return <tr key={c.id}>
              <td><strong>{c.name}</strong><div className="muted small">{c.ip}</div></td>
              <td>{c.version || "Unknown"}</td>
              <td>{status(c)}</td>
              <td>{last ? when(last.at) : "—"}</td>
              <td>{canEdit && c.connection?.enabled
                ? <button disabled={!!sending || !!cooldown} onClick={() => update(c)}>{sending === c.id ? "Sending…" : "Update from Zentryc"}</button>
                : "—"}</td>
            </tr>;
          })}</tbody>
        </table>
      </div>}
      {data?.clients.some(c => c.connection && !c.connection.enabled) && <p className="muted">
        Older clients need a one-time upgrade. Get the signed Windows installer from the <a href="https://zentryc.com/ota/zentrust/" target="_blank" rel="noreferrer">release portal</a> and install it over the existing client.
      </p>}
      {data && (data.accepts_updates || data.updates.length > 0) && <>
      <h2>Local releases</h2>
      <p className="muted">The separate local channel requires an offline-signed release and a configured controller release key.</p>
      <table>
        <thead><tr><th>Release</th><th>Platform</th><th>File</th><th>Added</th><th>State</th><th /></tr></thead>
        <tbody>
          {(data?.updates ?? []).map((u) => (
            <tr key={u.sha256}>
              <td>{u.product} {u.version}</td>
              <td>{u.platform}</td>
              <td>
                {u.file_name} <span className="muted small">{(u.size / 1048576).toFixed(1)} MB</span>
                <div className="muted small mono">sha256 {u.sha256.slice(0, 16)}…</div>
              </td>
              <td>{when(u.created_at)}</td>
              <td>{u.offered ? <Badge kind="approved">offered</Badge> : <Badge kind="sel">stored</Badge>}</td>
              <td className="row-actions">
                {canEdit && data.accepts_updates && !u.offered && <button onClick={() => run(() => api.post(`/updates/${u.sha256}/offer`))}>Offer</button>}
                {canEdit && u.offered && <button className="ghost" onClick={() => run(() => api.post(`/updates/${u.sha256}/withdraw`))}>Withdraw</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {data && data.updates.length === 0 && <p className="muted">No releases stored yet.</p>}
      </>}
      <h2>What devices run</h2>
      <table>
        <thead><tr><th>Platform</th><th>Version</th><th>Devices</th></tr></thead>
        <tbody>
          {(data?.running ?? []).map((r) => (
            <tr key={`${r.platform}-${r.version}`}>
              <td>{r.platform}</td>
              <td>{r.version || "unknown"}</td>
              <td>{r.devices}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Page>
  );
}
