import { useState } from "react";
import { api, when } from "../api";
import { confirmAction, Err, Page, useLoad } from "../ui";
import { RecordTable } from "../recordTable";
import "./verification.css";

type Scope = "networks" | "groups" | "devices";
type Policy = {
  mode: string; method: string; minutes: number; admin_minutes: number; trusted_minutes: number;
  groups: Record<string, number>; networks: Record<string, number>; devices: Record<string, number>; trusted: string[];
};
type Device = { id:string;name:string;user:string|null;client:string;decision:null|{state:string;minutes:number;required:boolean;verified_at:number|null;until:number|null;method:string} };
type Config = {policy:Policy;devices:Device[];users:[string,string][];networks:[string,string][];groups:string[];portal:string|null};
const choices = [
  ["disabled","Off","Keep existing enrollment and firewall controls."],
  ["optional","Optional","Ask only for specific devices, groups or networks."],
  ["required","Required","Every user device must verify."],
  ["adaptive","Adaptive","Use role limits, trusted computers and risk events."],
];
function duration(n:number){return n%1440===0?n/1440+" d":n%60===0?n/60+" h":n+" min"}
function TimeBox({label,value,set}:{label:string;value:number;set:(n:number)=>void}){
  return <label>{label}<input type="number" min={5} max={10080} required value={value||""} onChange={e=>set(Number(e.target.value))}/><small>{value?duration(value):"5–10080 minutes"}</small></label>
}

export default function Authentication(){
  const {data,error,reload}=useLoad(()=>api.get<Config>("/device-mfa"));
  const [draft,set]=useState<Policy|null>(null);
  const [scope,pick]=useState<Scope>("networks");
  const [target,select]=useState("");
  const [limit,change]=useState(30);
  const [assignments,link]=useState<Record<string,string>>({});
  const [busy,wait]=useState(false);
  const [err,fail]=useState<string|null>(null);
  const [message,info]=useState("");
  const [filter,search]=useState("");
  if(!data)return <Page title="Device MFA"><Err msg={error}/>{!error&&"Loading device policies…"}</Page>;
  const p=draft??data.policy;
  const targets:Record<Scope,[string,string][]>={networks:data.networks,groups:data.groups.map(g=>[g,g]),devices:data.devices.filter(d=>d.decision).map(d=>[d.id,d.name+" · "+d.id.slice(0,8)])};
  function update(x:Partial<Policy>){set({...p,...x});info("")}
  async function run(action:()=>Promise<unknown>,note:string){
    wait(true);fail(null);info("");
    try{await action();info(note);reload()}catch(e){fail((e as Error).message)}finally{wait(false)}
  }
  const devices=data.devices.filter(d=>[d.name,d.client,d.id,data.users.find(([id])=>id===d.user)?.[1],d.decision?.state??"machine"].join(" ").toLowerCase().includes(filter.trim().toLowerCase()));
  const userDevices=data.devices.filter(d=>d.decision);
  const missing=userDevices.filter(d=>!d.user).length;
  return <Page title="Device MFA">
    <div className="ztv">
      <header className="ztv-head"><div><h2>Network authentication</h2><p>Verify the person using each approved computer. Machine identities keep their own enrollment and access rules.</p></div><button className="ghost" onClick={reload}>Refresh</button></header>
      <div className="ztv-counts">{[
        ["Verified",userDevices.filter(d=>d.decision?.state==="verified").length],
        ["Needs verification",userDevices.filter(d=>["required","expired","revoked"].includes(d.decision!.state)).length],
        ["Unassigned",missing],["Machine identities",data.devices.length-userDevices.length]
      ].map(([name,n])=><div key={name}><span>{name}</span><strong>{n}</strong></div>)}</div>
      <Err msg={error??err}/>{message&&<div role="status" className="ok">{message}</div>}
      <form className="card" onSubmit={async e=>{
        e.preventDefault();
        if(!await confirmAction({title:"Apply device MFA policy?",body:"Mode or method changes clear device verifications. Required devices without a current verification lose network access until they verify. "+missing+" user devices have no assigned account. Keep the console accessible outside the mesh.",action:"Apply policy",danger:true}))return;
        await run(async()=>{await api.put("/device-mfa",p);set(null)},"Policy saved. Active clients will receive a new signed network map.");
      }}>
        <h3>Enforcement</h3>
        <div className="ztv-options">{choices.map(([k,title,text])=><label key={k} className={p.mode===k?"selected":""}>
          <span><input type="radio" name="mode" checked={p.mode===k} onChange={()=>update({mode:k})}/>{title}</span><small>{text}</small></label>)}</div>
        <div className="ztv-grid">
          <label>Accepted method<select value={p.method} onChange={e=>update({method:e.target.value})}>
          <option value="any">Any verified MFA</option><option value="totp">Authenticator app</option><option value="passkey">Passkey or security key</option><option value="sso">SSO with verified MFA</option></select></label>
          <TimeBox label="Standard · minutes" value={p.minutes} set={minutes=>update({minutes})}/>
          <TimeBox label="Admin maximum · minutes" value={p.admin_minutes} set={admin_minutes=>update({admin_minutes})}/>
          {p.mode==="adaptive"&&<TimeBox label="Trusted · minutes" value={p.trusted_minutes} set={trusted_minutes=>update({trusted_minutes})}/>}
        </div>
        {p.mode==="adaptive"&&<p>New network membership, quarantine or a new positive <code>identity.risk</code> signal requires fresh verification. A routine IP change keeps the current session.</p>}
        <div className="ztv-note"><b>Before enforcing</b> · Install Connect 0.0.62 or newer and assign an account to each Network ID device. Ensure users can reach the verification page before connecting. {data.portal?<a href={data.portal}>{data.portal}</a>:<a href="/system?tab=signin">Set the HTTPS console address in Sign-in</a>}. Keep administrator access restricted.</div>
        <h3>Specific requirements</h3>
        <p>Each entry requires MFA when enforcement is on. The shortest applicable session wins across all memberships on a device. A group requirement also holds unassigned computers until they have an owner.</p>
        <div className="ztv-grid">
          <label>Apply to<select value={scope} onChange={e=>{pick(e.target.value as Scope);select("")}}><option value="networks">Network</option><option value="groups">Group</option><option value="devices">Device</option></select></label>
          <label>Selection<select value={target} onChange={e=>select(e.target.value)}><option value="">Choose…</option>{targets[scope].map(([id,n])=><option key={id} value={id}>{n}</option>)}</select></label>
          <TimeBox label="Maximum · minutes" value={limit} set={change}/>
          <button type="button" className="secondary" disabled={!target||limit<5||limit>10080} onClick={()=>{update({[scope]:{...p[scope],[target]:limit}});select("")}}>Set requirement</button>
        </div>
        {(["networks","groups","devices"] as Scope[]).flatMap(k=>Object.entries(p[k]).map(([id,n])=><div className="ztv-line" key={k+id}><span>{k} · <b>{targets[k].find(([v])=>v===id)?.[1]??id}</b></span><span>{duration(n)}</span><button type="button" className="ghost" onClick={()=>{const m={...p[k]};delete m[id];update({[k]:m})}}>Remove</button></div>))}
        <div className="ztv-bar"><span>{draft?"Unsaved changes":"Current policy · "+data.policy.mode}</span><button type="button" className="ghost" disabled={!draft} onClick={()=>set(null)}>Discard</button><button disabled={!draft||busy}>Apply policy</button></div>
      </form>
      <div className="card">
        <header className="ztv-head"><h3>Devices and sessions</h3><input type="search" aria-label="Filter device sessions" placeholder="Search devices, users or status" value={filter} onChange={e=>search(e.target.value)}/></header>
        <p>Linking an account applies its group permissions. Trust changes take effect after applying the policy and verifying again. To permanently block a device, revoke it under Devices.</p>
        <RecordTable id="device-authentication" label="Devices and sessions"><thead><tr><th>Device</th><th>Account</th><th>Verification</th><th>Expires</th><th>Actions</th></tr></thead>
        <tbody>{devices.map(d=><tr key={d.id}><td><b>{d.name}</b><small>{d.id.slice(0,8)} · {d.client||"No version"}</small></td>
        <td>{!d.decision?"Machine identity":d.user?data.users.find(([id])=>id===d.user)?.[1]??"Unavailable":<div className="ztv-assign"><select aria-label={"Assign "+d.name} value={assignments[d.id]??""} onChange={e=>link({...assignments,[d.id]:e.target.value})}><option value="">Select user</option>{data.users.map(([id,n])=><option value={id} key={id}>{n}</option>)}</select>
        <button className="secondary" disabled={!assignments[d.id]||busy} onClick={async()=>{if(await confirmAction({title:"Link "+d.name+"?",body:"This computer will inherit the selected user’s group permissions. Check the device ID and user before proceeding. This assignment is permanent.",action:"Link account",danger:true}))await run(()=>api.post("/device-mfa/"+d.id+"/assign",{user:assignments[d.id]}),"Account linked.")}}>Link</button></div>}</td>
        <td>{d.decision?<><span className={"ztv-state "+d.decision.state}>{d.decision.state}</span><small>{d.decision.method||"—"} · {duration(d.decision.minutes)}</small></>:"Service"}</td>
        <td>{d.decision?.until?when(d.decision.until):"—"}</td>
        <td>{d.decision&&<div className="ztv-actions">{p.mode==="adaptive"&&d.user&&<label><input type="checkbox" checked={p.trusted.includes(d.id)} onChange={e=>update({trusted:e.target.checked?[...p.trusted,d.id]:p.trusted.filter(id=>id!==d.id)})}/> Trusted</label>}
        {d.decision.state==="verified"&&<button className="danger" disabled={busy} onClick={async()=>{if(await confirmAction({title:"Revoke verification?",body:d.name+" will need fresh MFA before it can connect again.",action:"Revoke session",danger:true}))await run(()=>api.post("/device-mfa/"+d.id+"/revoke",{}),"Verification revoked.")}}>Revoke</button>}</div>}</td>
        </tr>)}</tbody></RecordTable>
        {!devices.length&&<p>No matching devices.</p>}
      </div>
    </div>
  </Page>
}

export function VerifyDevice({recovery=false}:{recovery?:boolean}){
  const [device,edit]=useState(""),[otp,type]=useState(""),[err,fail]=useState<string|null>(null);
  const [busy,wait]=useState(false),[ok,done]=useState(""),[codes,save]=useState<string[]>([]);
  return <div className="ztv"><form className="card" onSubmit={async e=>{
    e.preventDefault();wait(true);fail(null);done("");
    try{
     if(recovery&&!await confirmAction({title:"Replace all recovery codes?",body:"Previous recovery codes stop working immediately. Store the new codes offline.",action:"Generate codes",danger:true}))return;
     if(otp)await api.post("/me/totp/verify",{code:otp});
     if(recovery)save((await api.post<{codes:string[]}>("/me/recovery-codes",{})).codes);
     else{const r=await api.post<{name:string;until:number}>("/me/device-verification",{code:device});edit("");done(r.name+" verified until "+when(r.until)+". Your client will reconnect automatically if approved and compliant.")}
    }catch(e){fail((e as Error).message)}finally{type("");wait(false)}
  }}>
    <h2>{recovery?"Recovery codes":"Verify a computer"}</h2>
    <p>{recovery?"Each backup code works once with your password for console sign-in. It cannot verify a network device. Ask your administrator to reset a lost authenticator.":"In ZenTrust Connect on this computer, select Verify now. Enter the device code here. Only verify a computer you recognize."}</p>
    <div className="ztv-grid">
      {!recovery&&<label>Device code<input value={device} onChange={e=>edit(e.target.value)} autoComplete="off" placeholder="16 characters" required maxLength={24}/></label>}
      <label>Authenticator code<input aria-label="New verification code" value={otp} onChange={e=>type(e.target.value)} pattern="[0-9]{6}" maxLength={6} inputMode="numeric" autoComplete="one-time-code" placeholder="If needed"/></label>
      <button disabled={busy||(!recovery&&device.replace(/[ -]/g,"").length!==16)}>{recovery?"Generate recovery codes":"Verify computer"}</button>
    </div>
    <p>Leave the authenticator field blank if you just signed in with MFA. Each verification requires a fresh factor within three minutes. <a href="/account">Manage authenticators and passkeys</a></p>
    <Err msg={err}/>{ok&&<div className="ok" role="status">{ok}</div>}
    {!!codes.length&&<div className="ztv-note"><b>Save these codes now. They are shown once.</b>{codes.map(c=><div key={c}><code>{c}</code></div>)}<button type="button" onClick={()=>save([])}>I saved my codes</button></div>}
  </form></div>
}
