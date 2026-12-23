import { useState } from "react";
import { api, when } from "../api";
import { act, Badge, Err } from "../ui";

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

/** What GET /updates returns: Windows clients, local releases and the versions devices run. */
export interface UpdateFeed {
  clients: Client[];
  updates: Release[];
  accepts_updates: boolean;
  running: { platform: string; version: string; devices: number }[];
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

/** Compares dotted versions number by number; a build suffix after "-" is ignored. */
export function compareVersions(a: string, b: string): number {
  const parts = (v: string) => v.split("-")[0].split(".").map((x) => Number(x) || 0);
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
}

/** The newest Windows client version anything here has shown: a running client or a stored release. */
export function newestKnown(feed: UpdateFeed | null): string {
  const seen = [...(feed?.clients ?? []).map((c) => c.version), ...(feed?.updates ?? []).filter((u) => /windows/i.test(u.platform)).map((u) => u.version)];
  return seen.filter(Boolean).sort(compareVersions).pop() ?? "";
}

/** Asks one Windows client to update from the release portal, as the per-row and bulk actions do. */
export const requestUpdate = (id: string) => api.post("/updates/portal/" + id);

/** The fleet's versions, the one-time upgrade note for old clients and the local release channel. */
export function UpdateSummary({ data, canEdit, reload }: { data: UpdateFeed; canEdit: boolean; reload: () => void }) {
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, reload);
  return (
    <section className="device-updates">
      <h2>Client updates</h2>
      <p className="muted">
        Update asks a Windows client to check the <a href="https://zentryc.com/ota/zentrust/" target="_blank" rel="noreferrer">Zentryc release portal</a>.
        The client verifies the latest signed release and installs it if automatic updates are enabled; otherwise the user approves it in Windows Connect.
        Windows restarts require a scheduled time.
      </p>
      {data.clients.some((c) => c.connection && !c.connection.enabled) && <p className="muted">
        Older clients need a one-time upgrade. Get the signed Windows installer from the <a href="https://zentryc.com/zentrust/downloads/windows/" target="_blank" rel="noreferrer">Windows download page</a> and install it over the existing client.
      </p>}
      <Err msg={err} />
      <h3>What devices run</h3>
      <table className="compact">
        <thead><tr><th>Platform</th><th>Version</th><th>Devices</th></tr></thead>
        <tbody>
          {data.running.map((r) => (
            <tr key={`${r.platform}-${r.version}`}><td>{r.platform}</td><td>{r.version || "unknown"}</td><td>{r.devices}</td></tr>
          ))}
        </tbody>
      </table>
      {!data.running.length && <p className="muted">No devices report a version yet.</p>}
      {(data.accepts_updates || data.updates.length > 0) && <>
        <h3>Local releases</h3>
        <p className="muted">The separate local channel requires an offline-signed release and a configured controller release key.</p>
        <table>
          <thead><tr><th>Release</th><th>Platform</th><th>File</th><th>Added</th><th>State</th><th /></tr></thead>
          <tbody>
            {data.updates.map((u) => (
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
        {data.updates.length === 0 && <p className="muted">No releases stored yet.</p>}
      </>}
    </section>
  );
}
