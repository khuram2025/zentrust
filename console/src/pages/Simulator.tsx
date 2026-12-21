import {useEffect,useState} from "react";
import {useLocation} from "../nav";
import {api,Rule,PostureCheck,when} from "../api";
import {Err,Page,useLoad} from "../ui";
import {Grant,useSecurity} from "./security";
import {ordered} from "./Topology";

type Impact={
 label:string;at:number;before:number;after:number;affected:string[];
 changes:{from:string;to:string;before:Grant[]|null;after:Grant[]|null}[];
 quarantine:{name:string;before:string|null;after:string|null}[];
};
const format=(g:Grant[]|null)=>g?.map(x=>x.net+" · "+x.ports.join(", ")+(x.until?" until "+when(x.until):"")).join(" / ")||"Blocked";

export function DraftPreview({scenario,disabled=false}:{scenario:object;disabled?:boolean}){
 const [result,set]=useState<{key:string;impact:Impact}|null>(null);
 const [error,err]=useState<string|null>(null);
 const [busy,wait]=useState(false);
 const key=JSON.stringify(scenario);
 const r=result?.key===key?result.impact:null;
 async function run(){
  wait(true);err(null);set(null);
  try{set({key,impact:await api.post<Impact>("/security/simulate",scenario)})}
  catch(e){err((e as Error).message)}
  finally{wait(false)}
 }
 return <div className="ops-preview">
  <div className="sec-line"><button type="button" disabled={busy||disabled} onClick={run}>{busy?"Calculating…":"Preview impact"}</button><span className="muted small">Read-only · Uses current memberships, schedules, MFA and health results</span></div>
  <Err msg={error}/>
  {r&&<div aria-live="polite">
   <div className="sec-line"><h3>{r.label}</h3><small>{when(r.at)}</small></div>
   <div className="ops-impact"><div><b>{r.affected.length}</b>Affected devices</div><div><b>{r.before} → {r.after}</b>Allowed directions</div><div><b>{r.changes.length}</b>Changed directions</div></div>
   <p>{r.affected.join(", ")||"No change to current mesh access or quarantine."}</p>
   {r.quarantine.map((q,i)=><div key={i} className="sec-preview">{q.name} · {q.before||"Unrestricted by quarantine"} → {q.after||"Released"}</div>)}
   {!!r.changes.length&&<div className="sec-scroll"><table><thead><tr><th>From</th><th>To</th><th>Current</th><th>Proposed</th></tr></thead>
   <tbody>{r.changes.map((d,i)=><tr key={i}><td>{d.from}</td><td>{d.to}</td><td>{format(d.before)}</td><td><span className={d.after?"ops-ok":"ops-fail"}>{format(d.after)}</span></td></tr>)}</tbody></table></div>}
  </div>}
 </div>;
}

export default function Simulator({canEdit}:{canEdit:boolean}){
 const security=useSecurity();
 const rules=useLoad(()=>api.get<Rule[]>("/rules"));
 const checks=useLoad(()=>api.get<PostureCheck[]>("/posture-checks"));
 const [kind,setKind]=useState("quarantine");
 const linked=useLocation().params.get("device")||"";
 const [value,setValue]=useState(linked);
 useEffect(()=>{if(linked){setKind("quarantine");setValue(linked)}},[linked]);
 const choices=kind==="quarantine"?ordered(security.devices).map(n=>[n.id,n.name]):
   kind==="toggle"?(rules.data||[]).map(r=>[r.id,(r.enabled?"Disable · ":"Enable · ")+r.name]):
   (checks.data||[]).filter(c=>!c.required).map(c=>[c.name,c.name]);
 const item=choices.find(c=>c[0]===value)?.[0]||choices[0]?.[0]||"";
 const scenario={kind,[kind==="quarantine"?"device":kind==="toggle"?"id":"name"]:item};
 return <Page title="Policy simulator" actions={canEdit&&<a className="button" href="/firewall-rules">Preview a rule draft →</a>}>
  <Err msg={security.error||checks.error||rules.error}/>
  <div className="sec"><div className="sec-box">
   <div className="sec-line"><h2>What would change?</h2><div className="sec-segment">
    {[["quarantine","Quarantine device"],["toggle","Toggle rule"],["require","Require check"]].map(([id,title])=>
     <button key={id} className="ghost" aria-pressed={id===kind} onClick={()=>{setKind(id);setValue("")}}>{title}</button>)}
   </div></div>
   <div className="ops-picker"><label>Scenario target <select aria-label="Scenario target" value={item} onChange={e=>setValue(e.target.value)}>
    {!choices.length&&<option>No eligible targets</option>}{choices.map(([id,name])=><option key={id} value={id}>{name}</option>)}
   </select></label></div>
   <DraftPreview scenario={scenario} disabled={!item}/>
  </div><div className="sec-line"><span className="muted">A preview never saves changes or sends updates to agents.</span><a href="/firewall">Live matrix →</a></div></div>
 </Page>;
}
