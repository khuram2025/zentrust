import { useState } from "react";
import { api, when } from "../api";
import { act, Badge, Err, Page, useLoad } from "../ui";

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

interface Data {
  updates: Release[];
  accepts_updates: boolean;
  running: { platform: string; version: string; devices: number }[];
}

export default function Updates({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<Data>("/updates"));
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, reload);
  return (
    <Page title="Client updates">
      <p className="muted">
        Releases are signed offline with a ZenTrust release key. Devices check that signature against the key built into them, so this
        controller can only pass releases on, never make its own. To add a release, copy it and its manifest into{" "}
        <code>/var/lib/zentrust-releases</code> on the appliance, run{" "}
        <code>zt-controller add-update --manifest FILE.manifest.json --file FILE</code>, then offer it here. Devices on that platform with
        an older version download it and install it. Offering never downgrades a device.
      </p>
      <Err msg={error ?? err} />
      {data && !data.accepts_updates && (
        <div className="error">This controller was built without release keys, so it cannot accept releases.</div>
      )}
      <h2>Releases</h2>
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
                {canEdit && !u.offered && <button onClick={() => run(() => api.post(`/updates/${u.sha256}/offer`))}>Offer</button>}
                {canEdit && u.offered && <button className="ghost" onClick={() => run(() => api.post(`/updates/${u.sha256}/withdraw`))}>Withdraw</button>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {data && data.updates.length === 0 && <p className="muted">No releases stored yet.</p>}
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
