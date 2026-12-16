import { useState } from "react";
import { api, CheckSpec, PostureCheck } from "../api";
import { act, Badge, Err, Page, splitList, useLoad } from "../ui";

type Kind = CheckSpec["kind"];

const KINDS: { kind: Kind; label: string }[] = [
  { kind: "client_version", label: "ZenTrust client version" },
  { kind: "os_version", label: "Operating system version" },
  { kind: "firewall", label: "Host firewall on" },
  { kind: "disk_encryption", label: "Disk encrypted" },
  { kind: "process", label: "A process is running (EDR, antivirus)" },
  { kind: "file", label: "A file exists" },
];

interface Draft {
  name: string;
  description: string;
  platforms: string[];
  required: boolean;
  kind: Kind;
  min: string;
  winBuild: string;
  kernel: string;
  macos: string;
  names: string;
  path: string;
  sha256: string;
}

const empty: Draft = {
  name: "",
  description: "",
  platforms: [],
  required: false,
  kind: "firewall",
  min: "",
  winBuild: "",
  kernel: "",
  macos: "",
  names: "",
  path: "",
  sha256: "",
};

function spec(d: Draft): CheckSpec {
  switch (d.kind) {
    case "client_version":
      return { kind: d.kind, min: d.min };
    case "os_version":
      return { kind: d.kind, min_windows_build: d.winBuild ? Number(d.winBuild) : null, min_linux_kernel: d.kernel || null, min_macos: d.macos || null };
    case "process":
      return { kind: d.kind, names: splitList(d.names) };
    case "file":
      return { kind: d.kind, path: d.path, sha256: d.sha256 || null };
    default:
      return { kind: d.kind };
  }
}

function toDraft(c: PostureCheck): Draft {
  const s = c.spec;
  return {
    ...empty,
    name: c.name,
    description: c.description,
    platforms: c.platforms,
    required: c.required,
    kind: s.kind,
    min: s.kind === "client_version" ? s.min : "",
    winBuild: s.kind === "os_version" && s.min_windows_build ? String(s.min_windows_build) : "",
    kernel: s.kind === "os_version" ? s.min_linux_kernel ?? "" : "",
    macos: s.kind === "os_version" ? s.min_macos ?? "" : "",
    names: s.kind === "process" ? s.names.join(", ") : "",
    path: s.kind === "file" ? s.path : "",
    sha256: s.kind === "file" ? s.sha256 ?? "" : "",
  };
}

function describe(s: CheckSpec): string {
  switch (s.kind) {
    case "client_version":
      return `client ${s.min} or newer`;
    case "os_version":
      return [s.min_windows_build && `Windows build ${s.min_windows_build}+`, s.min_linux_kernel && `Linux kernel ${s.min_linux_kernel}+`, s.min_macos && `macOS ${s.min_macos}+`]
        .filter(Boolean)
        .join(", ");
    case "process":
      return `one of ${s.names.join(", ")} running`;
    case "file":
      return `${s.path}${s.sha256 ? " with the expected SHA-256" : ""}`;
    case "firewall":
      return "host firewall on";
    case "disk_encryption":
      return "system disk encrypted";
  }
}

export default function Posture({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<PostureCheck[]>("/posture-checks"));
  const [err, setErr] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const run = act(setErr, () => {
    setDraft(null);
    setEditing(null);
    reload();
  });
  const body = (d: Draft): PostureCheck => ({ name: d.name, description: d.description, platforms: d.platforms, required: d.required, spec: spec(d) });

  return (
    <Page title="Device health" actions={canEdit && !draft && <button onClick={() => { setEditing(null); setDraft(empty); }}>New check</button>}>
      <p className="muted">
        Devices run these checks and report back every few minutes. A rule can ask for checks before it lets a device in. A device that
        fails a <strong>required</strong> check is quarantined: it can only reach rules marked for quarantined devices until it passes
        again. Checks apply to the platforms you pick, or to all of them.
      </p>
      <Err msg={error ?? err} />
      {draft && (
        <form className="card rule-editor" onSubmit={(e) => { e.preventDefault(); run(() => (editing ? api.put(`/posture-checks/${editing}`, body(draft)) : api.post("/posture-checks", body(draft)))); }}>
          <div className="grid2">
            <label>Name <input value={draft.name} disabled={!!editing} placeholder="edr-running" onChange={(e) => setDraft({ ...draft, name: e.target.value })} /></label>
            <label>Description <input value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} /></label>
            <label>
              What to check
              <select value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value as Kind })}>
                {KINDS.map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
              </select>
            </label>
            {draft.kind === "client_version" && <label>Lowest version <input value={draft.min} placeholder="0.2.0" onChange={(e) => setDraft({ ...draft, min: e.target.value })} /></label>}
            {draft.kind === "os_version" && (
              <>
                <label>Lowest Windows build <input inputMode="numeric" value={draft.winBuild} placeholder="19045" onChange={(e) => setDraft({ ...draft, winBuild: e.target.value })} /></label>
                <label>Lowest Linux kernel <input value={draft.kernel} placeholder="6.8" onChange={(e) => setDraft({ ...draft, kernel: e.target.value })} /></label>
                <label>Lowest macOS version <input value={draft.macos} placeholder="14.5" onChange={(e) => setDraft({ ...draft, macos: e.target.value })} /></label>
              </>
            )}
            {draft.kind === "process" && <label>Process names <input value={draft.names} placeholder="falcon-sensor, MsMpEng.exe" onChange={(e) => setDraft({ ...draft, names: e.target.value })} /></label>}
            {draft.kind === "file" && (
              <>
                <label>Path <input value={draft.path} placeholder="/etc/corp/managed" onChange={(e) => setDraft({ ...draft, path: e.target.value })} /></label>
                <label>SHA-256 (optional) <input value={draft.sha256} onChange={(e) => setDraft({ ...draft, sha256: e.target.value })} /></label>
              </>
            )}
          </div>
          <div className="row wrap">
            <span className="muted">Platforms:</span>
            {["windows", "linux", "macos"].map((p) => (
              <label key={p} className="check">
                <input
                  type="checkbox"
                  checked={draft.platforms.includes(p)}
                  onChange={(e) => setDraft({ ...draft, platforms: e.target.checked ? [...draft.platforms, p] : draft.platforms.filter((x) => x !== p) })}
                />{" "}
                {p}
              </label>
            ))}
            <span className="muted small">(none ticked: all)</span>
          </div>
          <label className="check">
            <input type="checkbox" checked={draft.required} onChange={(e) => setDraft({ ...draft, required: e.target.checked })} /> Required:
            quarantine devices that fail it
          </label>
          <div className="row">
            <button disabled={!draft.name}>{editing ? "Save check" : "Add check"}</button>
            <button type="button" className="ghost" onClick={() => { setDraft(null); setEditing(null); }}>Cancel</button>
          </div>
        </form>
      )}
      <table>
        <thead><tr><th>Check</th><th>Looks for</th><th>Platforms</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((c) => (
            <tr key={c.name}>
              <td>
                {c.name} {c.required && <Badge kind="revoked">required</Badge>}
                {c.description && <div className="muted small">{c.description}</div>}
              </td>
              <td>{describe(c.spec)}</td>
              <td>{c.platforms.length ? c.platforms.join(", ") : "all"}</td>
              <td className="row-actions">
                {canEdit && (
                  <>
                    <button className="ghost" onClick={() => { setEditing(c.name); setDraft(toDraft(c)); }}>Edit</button>
                    <button className="danger" onClick={() => confirm(`Delete check ${c.name}?`) && run(() => api.del(`/posture-checks/${c.name}`))}>Delete</button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {data && data.length === 0 && <p className="muted">No checks yet.</p>}
    </Page>
  );
}
