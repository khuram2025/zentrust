import {useState} from "react";
import {api,when} from "../api";
import {Err} from "../ui";
import {serviceName} from "./PolicyObjects";
import {Grant} from "./security";
import "./security.css";
import "./operations.css";

type Impact={
 label:string;at:number;before:number;after:number;affected:string[];
 changes:{from:string;to:string;before:Grant[]|null;after:Grant[]|null}[];
 quarantine:{name:string;before:string|null;after:string|null}[];
};
const format=(g:Grant[]|null)=>g?.map(x=>x.net+" · "+x.ports.map(serviceName).join(", ")+(x.until?" until "+when(x.until):"")).join(" / ")||"Blocked";

/** Read-only "what would change" for a rule draft, a quarantine or a newly required check. Nothing is saved. */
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
