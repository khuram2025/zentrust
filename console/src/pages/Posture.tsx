import { RecordTable } from "../recordTable";
import { DraftPreview } from "./DraftPreview";
import { useSecurity, useParams, State } from "./security";
import { useState } from "react";
import { api, CheckSpec, PostureCheck } from "../api";
import { act, Badge, confirmAction, Empty, Err, isPending, Page, PendingNote, splitList, Toolbar, useLoad } from "../ui";

type Kind = CheckSpec["kind"];

const KINDS: { kind: Kind; label: string }[] = [
  { kind: "defender", label:"Microsoft Defender antivirus & real-time protection" },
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
  defender: "0.0.28",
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
  defender: ["windows"],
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
  network_id?:string;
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
    network_id:c.network_id,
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
    case "defender":return "Defender service, antivirus and real-time protection on";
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

/** Health checks; `fixedNetwork` shows the checks that apply to one network: its own and the global ones. */
export default function Posture(props: { canEdit: boolean; fixedNetwork?: string }) {
  const checks = usePostureChecks();
  return <CheckList {...props} checks={checks} />;
}

export function usePostureChecks() {
  return useLoad(() => api.get<PostureCheck[]>("/posture-checks"));
}

export function CheckList({ canEdit, fixedNetwork, checks }: {
  canEdit: boolean; fixedNetwork?: string; checks: ReturnType<typeof usePostureChecks>;
}) {
  const { data, error, reload } = checks;
  const [err, setErr] = useState<string | null>(null);
  const {params,change}=useParams();
  const network=fixedNetwork||params.get("network")||"";
  const fleet=useSecurity();
  const networks=useLoad(()=>api.get<{id:string;name:string}[]>("/networks"));
  const [open,setOpen]=useState("");
  const [inventoryFor,setInventoryFor]=useState("");
  const inventory=useLoad(()=>inventoryFor?api.get<{software:{name:string;version:string}[]}|null>("/devices/"+inventoryFor+"/inventory"):Promise.resolve(null),[inventoryFor]);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [editing, setEditing] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const run = act(setErr, (r) => {
    setPending(isPending(r));
    setDraft(null);
    setEditing(null);
    fleet.reload();
    reload();
  });
  const body = (d: Draft): PostureCheck => ({ network_id:d.network_id,device_id: d.device_id, name: d.name, description: d.description, platforms: d.platforms, required: d.required, spec: spec(d) });

  const eligible=fleet.devices.filter(n=>n.state==="approved"&&(!draft?.device_id||n.id===draft.device_id)&&(!draft?.network_id||n.networks?.[draft.network_id])&&
    (!draft?.platforms.length||draft.platforms.some(p=>n.os.toLowerCase().includes(p))));
  const scope=(c:PostureCheck)=>c.device_id?fleet.devices.find(n=>n.id===c.device_id)?.name||c.device_id:c.network_id?networks.data?.find(n=>n.id===c.network_id)?.name||c.network_id:"All devices";
  const filtered=data?.filter(c=>(!network||network===c.network_id||(!!fixedNetwork&&!c.network_id&&!c.device_id))&&(!["Required","Reporting"].includes(params.get("mode")||"")||c.required===(params.get("mode")==="Required"))&&
   [c.name,c.description,scope(c),describe(c.spec)].join(" ").toLowerCase().includes((params.get("q")||"").toLowerCase()));
  return (
    <Page title="Health checks" actions={canEdit && !draft && <button onClick={() => {setEditing(null);setInventoryFor("");setDraft({...empty,network_id:network||undefined});}}>New check</button>}>
      <Err msg={error||err||fleet.error||networks.error}/>
      {!draft&&<div className="stack">
       <Toolbar>
        <div className="segment">{["All","Required","Reporting"].map(mode=><button key={mode} className="ghost" aria-pressed={(params.get("mode")||"All")===mode} onClick={()=>change({mode})}>{mode}</button>)}</div>
         <input type="search" aria-label="Search checks" placeholder="Search checks" value={params.get("q")||""} onChange={e=>change({q:e.target.value},true)}/>
         {!fixedNetwork&&<select aria-label="Network scope" value={network} onChange={e=>change({network:e.target.value})}><option value="">All scopes</option>
          {networks.data?.map(n=><option key={n.id} value={n.id}>{n.name}</option>)}</select>}
       </Toolbar>
       <p className="muted">Client checks run {fleet.data?"every "+fleet.data.interval/60+" minutes":"periodically"} and on rule changes. Required failures quarantine a device across the mesh. Reporting checks can also be used as access conditions.</p>
      </div>}
      <PendingNote show={pending} />
      {draft && (
        <form className="card rule-editor" onSubmit={(e) => { e.preventDefault(); run(() => (editing ? api.put(`/posture-checks/${editing}`, body(draft)) : api.post("/posture-checks", body(draft)))); }}>
          <div className="line"><h2>{editing?"Edit health check":"New health check"}</h2>
           <label>Applies to <select aria-label="Applies to" disabled={!!editing}
             value={draft.device_id?"device:"+draft.device_id:draft.network_id?"network:"+draft.network_id:""}
             onChange={e=>{const [kind,id]=e.target.value.split(":");setDraft({...draft,device_id:kind==="device"?id:undefined,network_id:kind==="network"?id:undefined})}}>
             <option value="">All eligible devices</option>
             <optgroup label="Approved network members">{networks.data?.map(n=><option key={n.id} value={"network:"+n.id}>{n.name}</option>)}</optgroup>
             <optgroup label="Individual device">{fleet.devices.map(n=><option key={n.id} value={"device:"+n.id}>{n.name}</option>)}</optgroup>
           </select></label>
          </div>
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
              <label>Read inventory from<select value={inventoryFor} onChange={e=>setInventoryFor(e.target.value)}>
               <option value="">Choose a Windows device</option>
               {fleet.devices.filter(n=>/windows/i.test(n.os)).map(n=><option key={n.id} value={n.id}>{n.name}</option>)}
              </select></label>
              <label>Installed application<select value="" disabled={!inventoryFor||!inventory.data} onChange={e=>{
               const a=inventory.data?.software[Number(e.target.value)];
               if(a)setDraft({...draft,names:a.name,min:/^\d{1,6}(\.\d{1,6}){0,3}$/.test(a.version)?a.version:""});
              }}><option disabled value="">Select to fill name and version</option>{inventory.data?.software.map((a,i)=><option key={i} value={i}>{a.name} · {a.version||"Unknown"}</option>)}</select></label>
              <Err msg={inventory.error}/>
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
              Windows reads the device's MDM enrollments; the provider is matched against their provider ID (Intune is MS DM Server). macOS asks{" "}
              <code>profiles status</code>. Linux has no common enrollment to read: use a check reported by your MDM through the API instead.
            </p>
          )}
          {draft.kind === "source_network" && (
            <p className="muted small">
              Checks the current control connection. The controller may see a shared NAT or remote proxy address. A cloud tunnel or local proxy hides the source and fails this check.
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
          <div className="note">
           <strong>Eligible now · {eligible.length}</strong>
           <div>{eligible.map(n=>n.name).join(", ")||"No matching approved devices"}</div>
           {draft.network_id&&<small>Membership changes update this scope automatically.</small>}
           {draft.required&&<p className="note warn">A missing or failed result can remove all normal mesh access immediately. Only rules kept open for quarantined devices remain available until the device passes.</p>}
          </div>
          <label className="check">
            <input type="checkbox" checked={draft.required} onChange={(e) => setDraft({ ...draft, required: e.target.checked })} /> Required:
            {draft.device_id ? "quarantine only device " + draft.device_id + " if it fails" : "quarantine devices that fail it"}
          </label>
          {editing && draft.required && data?.some((c) => c.name === editing && !c.required) && (
            <DraftPreview scenario={{ kind: "require", name: editing }} />
          )}
          <div className="row">
            <button disabled={!draft.name}>{editing ? "Save check" : "Add check"}</button>
            <button type="button" className="ghost" onClick={() => { setDraft(null); setEditing(null); }}>Cancel</button>
          </div>
        </form>
      )}
      {!draft&&data&&!data.length?<Empty title="No health checks yet" action={canEdit&&<button onClick={()=>{setEditing(null);setInventoryFor("");setDraft({...empty,network_id:network||undefined});}}>New check</button>}>Health checks test each device, such as its firewall, disk encryption or EDR. A required check quarantines a device that fails it; a reporting check can be a condition in a firewall rule.</Empty>:!draft&&<><RecordTable id="checks" label="Health checks" external filters={["q"]} empty="">
       <thead><tr><th>Check</th><th>Requirement</th><th>Scope</th><th>Results</th><th/></tr></thead>
       <tbody>{filtered?.map(c=>{
         const results=fleet.devices.filter(n=>n.state==="approved").flatMap(n=>n.health.filter(r=>r.name===c.name).map(r=>({n,r})));
         const count=results.filter(x=>x.r.ok).length;
         return <tr key={c.name}>
          <td><button className="link" aria-expanded={open===c.name} onClick={()=>setOpen(open===c.name?"":c.name)}>{c.name}</button>
            <div className="small muted">{c.description}</div>
            <Badge kind={c.required?"pending":"sel"}>{c.required?"Required":"Reporting"}</Badge>
            {SERVER_KINDS.includes(c.spec.kind)&&" · Controller"}
          </td>
          <td>{describe(c.spec)}<div className="muted small">{c.platforms.join(", ")||"All platforms"}</div></td>
          <td>{scope(c)}<div className="muted small">{c.network_id?"Network":c.device_id?"Device":"Global"}</div></td>
          <td><button className="link" onClick={()=>setOpen(open===c.name?"":c.name)}>{results.length?count+" / "+results.length+" passed":"No targets"}</button>
           {open===c.name&&results.map(({n,r})=><div className="result" key={n.id}>
             <a href={"/devices?device="+n.id+"&tab=health"}>{n.name}</a> <State value={r.ok==null?"Waiting":r.ok?"Passed":"Failed"}/><div>{r.detail}</div>
           </div>)}
           {open===c.name&&<a href={"/monitor?tab=activity&q="+encodeURIComponent(c.name)}>View history</a>}
          </td>
          <td>{canEdit&&<div className="row wrap">
           <button className="ghost" onClick={()=>{setEditing(c.name);setInventoryFor("");setDraft(toDraft(c))}}>Edit</button>
           <button className="ghost" onClick={()=>{setEditing(null);setInventoryFor("");setDraft({...toDraft(c),name:"",required:false})}}>Duplicate</button>
           <button className="danger" onClick={()=>confirmAction({title:"Delete check "+c.name+"?",body:"Devices are no longer evaluated against this check.",action:"Delete check",danger:true})
             .then(async ok=>ok&&run(()=>api.del("/posture-checks/"+c.name)))}>Delete</button>
          </div>}</td></tr>
       })}</tbody>
      </RecordTable>{filtered&&!filtered.length&&<p className="empty">No matching checks.</p>}</>}
    </Page>
  );
}
