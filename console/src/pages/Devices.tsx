import { useState } from "react";
import { api, Device, when } from "../api";
import { act, Badge, Err, FilterGroup, Page, Search, useLoad } from "../ui";

import DeviceDetail from "./DeviceDetail";

const STATUS: [string, string, (d: Device) => boolean][] = [
  ["online", "Online", (d) => d.online],
  ["offline", "Offline", (d) => !d.online],
];
const STATE: [string, string, (d: Device) => boolean][] = [
  ["approved", "Approved", (d) => d.state === "approved"],
  ["pending", "Awaiting approval", (d) => d.state === "pending"],
  ["revoked", "Revoked", (d) => d.state === "revoked"],
];
const failing = (d: Device) => [...(d.posture ?? []), ...d.server_posture].some((r) => !r.ok);
const HEALTH: [string, string, (d: Device) => boolean][] = [
  ["quarantined", "In quarantine", (d) => !!d.quarantine],
  ["failing", "Failing a check", failing],
  ["routes", "Routes waiting", (d) => d.advertised_routes.some((r) => !d.approved_routes.includes(r))],
];

type Installer = { version: string; size: number; sha256: string; lab_only: boolean };

function WindowsDownload() {
  const { data, error } = useLoad(() => api.get<Installer | null>("/downloads/windows-x64"));
  if (error) return <span className="small muted">Installer unavailable</span>;
  if (!data) return null;
  return (
    <div className="agent-download">
      <div className="small">
        <div>Windows x64 · MSI {data.version} · {(data.size / 1048576).toFixed(1)} MiB</div>
        {data.lab_only && <strong>Private lab release · Managed enrollment required</strong>}
      </div>
      <a className="button" href="/api/downloads/windows-x64.msi" download
        title={"SHA-256 " + data.sha256}>
        <svg width="17" height="17" viewBox="0 0 20 20" fill="none" stroke="currentColor"
          strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M10 2v10m-4-4 4 4 4-4M3 12v4a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-4" />
        </svg>
        Download Windows agent
      </a>
    </div>
  );
}

export default function Devices({ canEdit, canTag, canRule }: { canRule: boolean; canEdit: boolean; canTag: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<Device[]>("/devices"));
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const open = new URLSearchParams(location.search).get("device");
  const [picked, setPicked] = useState<Record<string, string[]>>({});
  const run = act(setErr, reload);


  const groups: [string, typeof STATUS][] = [["Status", STATUS], ["State", STATE], ["Health", HEALTH]];
  const shown = (data ?? []).filter(
    (d) =>
      `${d.name} ${d.user ?? ""} ${d.ip} ${d.tags.join(" ")} ${d.state}`.toLowerCase().includes(filter.toLowerCase()) &&
      groups.every(([g, opts]) => !picked[g]?.length || opts.some(([id, , is]) => picked[g].includes(id) && is(d))),
  );
  const selected = data?.find((d) => d.id === open);
  if (open) {
    if (!selected) return <Page title="Device"><a href="/devices">All devices</a>
      <Err msg={error} />{!error && <p>{data ? "Device not found." : "Loading device…"}</p>}</Page>;
    return <DeviceDetail key={selected.id} d={selected} canEdit={canEdit} canTag={canTag}
      canRule={canRule} onChange={reload} error={error} />;
  }

  return (
    <Page
      title="Devices"
      actions={<WindowsDownload />}
      filters={
        <>
          <Search label="Search devices" value={filter} onChange={setFilter} />
          {groups.map(([g, opts]) => (
            <FilterGroup
              key={g}
              title={g}
              options={opts.map(([id, label, is]) => ({ id, label, count: (data ?? []).filter(is).length }))}
              picked={picked[g] ?? []}
              onChange={(p) => setPicked({ ...picked, [g]: p })}
            />
          ))}
        </>
      }
    >
      <Err msg={error ?? err} />
      <table>
        <thead>
          <tr><th>Name</th><th>Owner or tags</th><th>Address</th><th>State</th><th>Last seen</th><th /></tr>
        </thead>
        <tbody>
          {shown.map((d) => (
            <tr key={d.id} className={open === d.id ? "on" : ""}>
              <td>
                <span className={d.online ? "dot on" : "dot"} title={d.online ? "online" : "offline"} />
                <a href={"/devices?device=" + d.id}>{d.name}</a>
                <div className="muted small">{d.os}</div>
              </td>
              <td>{d.user ?? d.tags.map((t) => <Badge key={t} kind="tag">tag:{t}</Badge>)}</td>
              <td><code>{d.ip}</code></td>
              <td>
                <Badge kind={d.state}>{d.state}</Badge>{" "}
                {d.quarantine && <Badge kind="revoked">quarantined</Badge>}
                {d.advertised_routes.some((r) => !d.approved_routes.includes(r)) && <Badge kind="pending">routes waiting</Badge>}
              </td>
              <td>{d.online ? "now" : when(d.last_seen)}</td>
              <td className="row-actions">
                {canEdit && d.state === "pending" && <button onClick={() => run(() => api.post(`/devices/${d.id}/approve`))}>Approve</button>}
                {canEdit && d.state !== "revoked" && (
                  <button className="danger" onClick={() => confirm(`Revoke ${d.name}? It loses all access at once.`) && run(() => api.post(`/devices/${d.id}/revoke`))}>Revoke</button>
                )}
                {canEdit && d.state === "revoked" && (
                  <button className="ghost" onClick={() => run(() => api.del(`/devices/${d.id}`))}>Remove</button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {data && shown.length === 0 && (
        <p className="empty">{data.length ? "No devices match these filters." : "No devices yet. Create a setup key or ask a user to enrol."}</p>
      )}
    </Page>
  );
}
