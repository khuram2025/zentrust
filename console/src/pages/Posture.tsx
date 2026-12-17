import { useState } from "react";
import { api, CheckSpec, PostureCheck } from "../api";
import { act, Badge, Err, isPending, Page, PendingNote, splitList, useLoad } from "../ui";

type Kind = CheckSpec["kind"];

const KINDS: { kind: Kind; label: string }[] = [
  { kind: "software", label: "Installed Windows application" },
  { kind: "client_version", label: "ZenTrust client version" },
  { kind: "os_version", label: "Operating system version" },
  { kind: "firewall", label: "Host firewall on" },
  { kind: "disk_encryption", label: "Disk encrypted" },
  { kind: "process", label: "A process is running (EDR, antivirus)" },
  { kind: "file", label: "A file exists" },
  { kind: "screen_lock", label: "Screen locks when idle (client 0.0.4+)" },
  { kind: "secure_boot", label: "Secure Boot on (client 0.0.4+)" },
  { kind: "tpm", label: "TPM 2.0 present (client 0.0.4+)" },
  { kind: "domain", label: "Joined to a domain (client 0.0.4+)" },
  { kind: "registry", label: "Windows registry value (client 0.0.4+)" },
  { kind: "device_certificate", label: "Device certificate from your CA (client 0.0.13+)" },
  { kind: "mdm", label: "Enrolled in MDM (client 0.0.13+)" },
  { kind: "source_network", label: "Connects from a network (checked by the controller)" },
  { kind: "external", label: "Reported by EDR or MDM through the API (checked by the controller)" },
];

/** Kinds the controller judges itself; devices never run them. */
const SERVER_KINDS: Kind[] = ["source_network", "external"];

/** The first client that runs a kind, for kinds older clients cannot run: they count as failed there. */
const FIRST_CLIENT: Partial<Record<Kind, string>> = {
  software: "0.0.23",
  screen_lock: "0.0.4",
  secure_boot: "0.0.4",
  tpm: "0.0.4",
  domain: "0.0.4",
  registry: "0.0.4",
  device_certificate: "0.0.13",
  mdm: "0.0.13",
};

/** Platforms a kind runs on, when it does not run everywhere. */
const ONLY_ON: Partial<Record<Kind, string[]>> = {
  software: ["windows"],
  secure_boot: ["windows", "linux"],
  tpm: ["windows", "linux"],
  registry: ["windows"],
  mdm: ["windows", "macos"],
};

interface Draft {
  name: string;
  description: string;
  device_id?: string;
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
  idle: string;
  domain: string;
  regKey: string;
  regValue: string;
  regEquals: string;
  caPem: string;
  certPath: string;
  keyPath: string;
  provider: string;
  networks: string;
  attribute: string;
  maxAge: string;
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
  idle: "",
  domain: "",
  regKey: "",
  regValue: "",
  regEquals: "",
  caPem: "",
  certPath: "",
  keyPath: "",
  provider: "",
  networks: "",
  attribute: "",
  maxAge: "",
};

function spec(d: Draft): CheckSpec {
  switch (d.kind) {
    case "software":
      return {kind: "software", name: d.names.trim(), min: d.min.trim() || null};
    case "client_version":
      return { kind: d.kind, min: d.min };
    case "os_version":
      return { kind: d.kind, min_windows_build: d.winBuild ? Number(d.winBuild) : null, min_linux_kernel: d.kernel || null, min_macos: d.macos || null };
    case "process":
      return { kind: d.kind, names: splitList(d.names) };
    case "file":
      return { kind: d.kind, path: d.path, sha256: d.sha256 || null };
    case "screen_lock":
      return { kind: d.kind, max_idle_minutes: d.idle ? Number(d.idle) : null };
    case "domain":
      return { kind: d.kind, domain: d.domain || null };
    case "registry":
      return { kind: d.kind, key: d.regKey, value: d.regValue, equals: d.regEquals || null };
    case "device_certificate":
      return { kind: d.kind, ca_pem: d.caPem, path: d.certPath || null, key_path: d.keyPath || null };
    case "mdm":
      return { kind: d.kind, provider: d.provider || null };
    case "source_network":
      return { kind: d.kind, networks: splitList(d.networks) };
    case "external":
      return { kind: d.kind, attribute: d.attribute, max_age_minutes: d.maxAge ? Number(d.maxAge) : null };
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
    device_id: c.device_id,
    platforms: c.platforms,
    required: c.required,
    kind: s.kind,
    min: s.kind === "client_version" || s.kind === "software" ? s.min ?? "" : "",
    winBuild: s.kind === "os_version" && s.min_windows_build ? String(s.min_windows_build) : "",
    kernel: s.kind === "os_version" ? s.min_linux_kernel ?? "" : "",
    macos: s.kind === "os_version" ? s.min_macos ?? "" : "",
    names: s.kind === "software" ? s.name : s.kind === "process" ? s.names.join(", ") : "",
    path: s.kind === "file" ? s.path : "",
    sha256: s.kind === "file" ? s.sha256 ?? "" : "",
    idle: s.kind === "screen_lock" && s.max_idle_minutes ? String(s.max_idle_minutes) : "",
    domain: s.kind === "domain" ? s.domain ?? "" : "",
    regKey: s.kind === "registry" ? s.key : "",
    regValue: s.kind === "registry" ? s.value : "",
    regEquals: s.kind === "registry" ? s.equals ?? "" : "",
    caPem: s.kind === "device_certificate" ? s.ca_pem : "",
    certPath: s.kind === "device_certificate" ? s.path ?? "" : "",
    keyPath: s.kind === "device_certificate" ? s.key_path ?? "" : "",
    provider: s.kind === "mdm" ? s.provider ?? "" : "",
    networks: s.kind === "source_network" ? s.networks.join(", ") : "",
    attribute: s.kind === "external" ? s.attribute : "",
    maxAge: s.kind === "external" && s.max_age_minutes ? String(s.max_age_minutes) : "",
  };
}

function describe(s: CheckSpec): string {
  switch (s.kind) {
    case "software":
      return s.name + (s.min ? " " + s.min + " or newer" : " installed");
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
    case "screen_lock":
      return s.max_idle_minutes ? `screen locks within ${s.max_idle_minutes} min` : "screen locks when idle";
    case "secure_boot":
      return "Secure Boot on";
    case "tpm":
      return "TPM 2.0 present";
    case "domain":
      return s.domain ? `joined to ${s.domain}` : "joined to a domain";
    case "registry":
      return `${s.key}\\${s.value}${s.equals ? ` = ${s.equals}` : " set"}`;
    case "device_certificate":
      return `certificate from your CA${s.path ? ` (${s.path} elsewhere than Windows)` : ""}`;
    case "mdm":
      return s.provider ? `enrolled in MDM with ${s.provider}` : "enrolled in MDM";
    case "source_network":
      return `connects from ${s.networks.join(", ")}`;
    case "external":
      return `${s.attribute} reported true${s.max_age_minutes ? ` within ${s.max_age_minutes} min` : ""}`;
  }
}

export default function Posture({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<PostureCheck[]>("/posture-checks"));
  const [err, setErr] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const run = act(setErr, (r) => {
    setPending(isPending(r));
    setDraft(null);
    setEditing(null);
    reload();
  });
  const body = (d: Draft): PostureCheck => ({ device_id: d.device_id, name: d.name, description: d.description, platforms: d.platforms, required: d.required, spec: spec(d) });

  return (
    <Page title="Device health" actions={canEdit && !draft && <button onClick={() => { setEditing(null); setDraft(empty); }}>New check</button>}>
      <p className="muted">
        Devices run most of these checks and report back every few minutes; the controller judges network and EDR or MDM checks itself, so
        a device cannot fake them. A rule can ask for checks before it lets a device in. A device that
        fails a <strong>required</strong> check is quarantined: it can only reach rules marked for quarantined devices until it passes
        again. Checks created from a device apply only to that device. Other checks apply to the platforms you pick.
      </p>
      <Err msg={error ?? err} />
      <PendingNote show={pending} />
      {draft && (
        <form className="card rule-editor" onSubmit={(e) => { e.preventDefault(); run(() => (editing ? api.put(`/posture-checks/${editing}`, body(draft)) : api.post("/posture-checks", body(draft)))); }}>
          <div className="grid2">
            <label>Name <input value={draft.name} disabled={!!editing} placeholder="edr-running" onChange={(e) => setDraft({ ...draft, name: e.target.value })} /></label>
            <label>Description <input value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} /></label>
            <label>
              What to check
              <select
                value={draft.kind}
                onChange={(e) => {
                  const kind = e.target.value as Kind;
                  const only = ONLY_ON[kind];
                  // kinds that run on some platforms only need them named
                  const kept = only ? draft.platforms.filter((p) => only.includes(p)) : draft.platforms;
                  setDraft({ ...draft, kind, platforms: only && kept.length === 0 ? only : kept });
                }}
              >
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
            {draft.kind === "software" && <>
              <label>Exact name from device inventory<input required value={draft.names} placeholder="ZenTrust" onChange={e => setDraft({...draft, names:e.target.value})} /></label>
              <label>Minimum version (optional)<input value={draft.min} placeholder="0.0.23" onChange={e => setDraft({...draft, min:e.target.value})} /></label>
            </>}
            {draft.kind === "process" && <label>Process names <input value={draft.names} placeholder="falcon-sensor, MsMpEng.exe" onChange={(e) => setDraft({ ...draft, names: e.target.value })} /></label>}
            {draft.kind === "file" && (
              <>
                <label>Path <input value={draft.path} placeholder="/etc/corp/managed" onChange={(e) => setDraft({ ...draft, path: e.target.value })} /></label>
                <label>SHA-256 (optional) <input value={draft.sha256} onChange={(e) => setDraft({ ...draft, sha256: e.target.value })} /></label>
              </>
            )}
            {draft.kind === "screen_lock" && <label>Locks within (minutes, optional) <input inputMode="numeric" value={draft.idle} placeholder="10" onChange={(e) => setDraft({ ...draft, idle: e.target.value })} /></label>}
            {draft.kind === "domain" && <label>Domain (optional: any) <input value={draft.domain} placeholder="corp.example" onChange={(e) => setDraft({ ...draft, domain: e.target.value })} /></label>}
            {draft.kind === "device_certificate" && (
              <>
                <label>Certificate file on Linux and macOS <input value={draft.certPath} placeholder="/etc/pki/zentrust/device.pem" onChange={(e) => setDraft({ ...draft, certPath: e.target.value })} /></label>
                <label>Key file (optional) <input value={draft.keyPath} placeholder="/etc/pki/zentrust/device.key" onChange={(e) => setDraft({ ...draft, keyPath: e.target.value })} /></label>
              </>
            )}
            {draft.kind === "mdm" && <label>Provider (optional, Windows only) <input value={draft.provider} placeholder="MS DM Server" onChange={(e) => setDraft({ ...draft, provider: e.target.value })} /></label>}
            {draft.kind === "source_network" && (
              <label>Networks <input value={draft.networks} placeholder="198.51.100.0/24, 10.0.0.0/8" onChange={(e) => setDraft({ ...draft, networks: e.target.value })} /></label>
            )}
            {draft.kind === "external" && (
              <>
                <label>Attribute <input value={draft.attribute} placeholder="edr_healthy" onChange={(e) => setDraft({ ...draft, attribute: e.target.value })} /></label>
                <label>Report no older than (minutes, optional) <input inputMode="numeric" value={draft.maxAge} placeholder="60" onChange={(e) => setDraft({ ...draft, maxAge: e.target.value })} /></label>
              </>
            )}
            {draft.kind === "registry" && (
              <>
                <label>Key <input value={draft.regKey} placeholder={"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender"} onChange={(e) => setDraft({ ...draft, regKey: e.target.value })} /></label>
                <label>Value name <input value={draft.regValue} placeholder="DisableAntiSpyware" onChange={(e) => setDraft({ ...draft, regValue: e.target.value })} /></label>
                <label>Must equal (optional) <input value={draft.regEquals} placeholder="0" onChange={(e) => setDraft({ ...draft, regEquals: e.target.value })} /></label>
              </>
            )}
          </div>
          {draft.kind === "device_certificate" && (
            <>
              <label>
                Issuing CA certificates (PEM)
                <textarea rows={6} value={draft.caPem} placeholder={"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"} onChange={(e) => setDraft({ ...draft, caPem: e.target.value })} />
              </label>
              <p className="muted small">
                The device needs a certificate that chains to one of these CAs, is valid now and allows client authentication. Windows looks in
                the machine's personal store and needs the private key there. Linux and macOS read the certificate file (intermediates may follow
                it) and, when you give one, check that the key file matches.
              </p>
            </>
          )}
          {draft.kind === "mdm" && (
            <p className="muted small">
              Windows reads the device's MDM enrolments; the provider is matched against their provider ID (Intune is MS DM Server). macOS asks{" "}
              <code>profiles status</code>. Linux has no common enrolment to read: use a check reported by your MDM through the API instead.
            </p>
          )}
          {draft.kind === "source_network" && (
            <p className="muted small">
              The address the controller sees the device's connection come from. Behind a proxy or load balancer that is the proxy's address.
            </p>
          )}
          {draft.kind === "external" && (
            <p className="muted small">
              Your EDR or MDM server reports attributes with an API token: <code>POST /api/device-signals</code> with{" "}
              <code>{'{"source": "edr", "devices": [{"device": "<id or name>", "attributes": {"' + (draft.attribute || "edr_healthy") + '": true}}]}'}</code>.
            </p>
          )}
          {FIRST_CLIENT[draft.kind] && (
            <p className="muted small">
              Clients older than {FIRST_CLIENT[draft.kind]} cannot run this check. They keep working, but the check counts as failed for them until
              they are updated.
            </p>
          )}
          <div className="row wrap">
            <span className="muted">Platforms:</span>
            {(ONLY_ON[draft.kind] ?? ["windows", "linux", "macos"]).map((p) => (
              <label key={p} className="check">
                <input
                  type="checkbox"
                  checked={draft.platforms.includes(p)}
                  onChange={(e) => setDraft({ ...draft, platforms: e.target.checked ? [...draft.platforms, p] : draft.platforms.filter((x) => x !== p) })}
                />{" "}
                {p}
              </label>
            ))}
            <span className="muted small">{ONLY_ON[draft.kind] ? "(pick at least one)" : "(none ticked: all)"}</span>
          </div>
          <label className="check">
            <input type="checkbox" checked={draft.required} onChange={(e) => setDraft({ ...draft, required: e.target.checked })} /> Required:
            {draft.device_id ? "quarantine only device " + draft.device_id + " if it fails" : "quarantine devices that fail it"}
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
                {c.name} {c.required && <Badge kind="revoked">required</Badge>}{" "}
                {SERVER_KINDS.includes(c.spec.kind) && <Badge kind="sel">checked by controller</Badge>}
                {c.description && <div className="muted small">{c.description}</div>}
              </td>
              <td>{describe(c.spec)}</td>
              <td>{c.platforms.length ? c.platforms.join(", ") : "all"}
                {c.device_id && <div><a href={"/devices?device=" + c.device_id + "&tab=health"}>Device {c.device_id.slice(0,8)}</a></div>}
              </td>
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
