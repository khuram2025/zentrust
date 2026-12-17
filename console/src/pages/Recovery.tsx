import {useState,useEffect} from "react";
import {api,when,PostureCheck} from "../api";
import {Err,Page,useLoad} from "../ui";
import {Node,State,status,useParams,useSecurity,Refresh} from "./security";
import {ordered} from "./Topology";

export function advice(c?:PostureCheck){
 const s=c?.spec;
 switch(s?.kind){
  case "software":return "Install or update "+s.name+(s.min?" to "+s.min+" or later":"")+" using the approved installer.";
  case "defender":return "Verify the Defender service, antivirus and real-time protection are running.";
  case "os_version":return "Apply OS updates to meet "+[s.min_windows_build&&("Windows build "+s.min_windows_build),s.min_linux_kernel&&("kernel "+s.min_linux_kernel),s.min_macos&&("macOS "+s.min_macos)].filter(Boolean).join(" / ")+".";
  case "client_version":return "Upgrade the agent to "+s.min+" or later.";
  case "firewall":return "Restore the host firewall using the approved configuration.";
  case "external":return "Request a fresh signal from the device management system.";
  case "source_network":return "Reconnect from an approved network.";
  default:return "Review the check requirement and correct the endpoint configuration.";
 }
}
export function Picker({nodes,current,select}:{nodes:Node[];current:Node;select:(v:string)=>void}){
 return <label>Device <select aria-label="Device" value={current.id} onChange={e=>select(e.target.value)}>{nodes.map(n=><option value={n.id} key={n.id}>{n.name}</option>)}</select></label>
}
export default function Recovery({canEdit}:{canEdit:boolean}){
 const {params,change}=useParams();
 const {devices,data,error,reload}=useSecurity(4000);
 const checks=useLoad(()=>api.get<PostureCheck[]>("/posture-checks"));
 const nodes=ordered(devices);
 const n=nodes.find(x=>x.id===params.get("device"))||nodes.find(x=>x.quarantine)||nodes[0];
 useEffect(()=>{
   if(n&&!params.has("device"))change({device:n.id},true);
 },[n?.id,params]);
 return <Page title="Remediation" actions={<Refresh time={data?.at} reload={reload}/>}>
  <Err msg={error||checks.error}/>
  {n&&data?<div className="sec"><div className="sec-line">
   <Picker current={n} nodes={nodes} select={device=>change({device})}/>
   <div className="row"><State value={n.online?"Online":"Offline"}/><State value={status(n)}/></div></div>
   <RecoveryPanel key={n.id} node={n} canEdit={canEdit} checks={checks.data||[]} reload={reload} time={data.at}/>
   </div>:<p>{data?"No approved devices.":"Loading devices…"}</p>}
 </Page>;
}

function RecoveryPanel({node:n,checks,canEdit,reload,time}:{node:Node;checks:PostureCheck[];canEdit:boolean;reload:()=>void;time:number}){
 const [busy,setBusy]=useState(false);
 const [error,setError]=useState<string|null>(null);
 const [request,setRequest]=useState("");
 const o=n.observation;
 const pending=o?.pending&&time-o.pending[1]<90;
 const completed=o?.completed;
 const available=n.online&&!!o?.at&&n.health.some(c=>c.source==="Agent");
 const cooldown=completed&&time-completed[1]<10;
 async function run(){
  setBusy(true);setError(null);
  try{const r=await api.post<{request:string}>("/security/recheck/"+n.id);setRequest(r.request);reload()}
  catch(e){setError((e as Error).message)}
  finally{setBusy(false)}
 }
 return <>
  <section className="sec-box">
   <div className="sec-line"><h2>{n.name} · {n.health.filter(c=>c.ok).length} of {n.health.length} passed</h2>
    {canEdit&&<button onClick={run} disabled={!available||busy||!!pending||!!cooldown}>{busy||pending?"Checking…":"Recheck now"}</button>}</div>
   <Err msg={error}/>
   {n.quarantine&&<div className="sec-preview sec-caution">{n.quarantine}</div>}
   <div className="ops-note" role="status">{pending?"Waiting for the agent to report.":request&&completed?.[0]===request?"Recheck complete · "+when(completed[1]):request?"No matching response yet. Refresh the result or retry after 90 seconds.":completed?"Last recheck · "+when(completed[1]):"Last agent report · "+when(n.reported)}</div>
   <div className="sec-scroll"><table><thead><tr><th>Check</th><th>Result</th><th>Evidence</th><th>Next action</th></tr></thead>
   <tbody>{n.health.map(c=><tr key={c.name}><td><a href={"/device-health?q="+encodeURIComponent(c.name)}>{c.name}</a><div className="small muted">{c.required?"Required":"Reporting"} · {c.source}</div></td>
    <td><State value={c.ok==null?"Waiting":c.ok?"Passed":"Failed"}/></td>
    <td>{c.detail||"No fresh evidence"}</td><td>{c.ok?"None":advice(checks.find(h=>h.name===c.name))}</td></tr>)}</tbody></table></div>
    {!available&&<div className="ops-note">Immediate checks need an online 0.0.29+ agent with applicable checks.</div>}
  </section>
  <section className="sec-box"><div className="sec-line"><h2>Automatic recovery</h2><a href={"/audit-trail?q="+n.id}>Review activity →</a></div>
   <div className="ops-note">Agents on 0.0.29+ retry failed checks after at most 60 seconds, plus evaluation time. A fresh pass restores eligible grants once all requirements are met. Administrative quarantine stays in force until an administrator releases it.</div>
   <div className="row wrap"><a href={"/topology?device="+n.id}>Check mesh paths</a><a href={"/devices?device="+n.id+"&tab=settings"}>Device settings</a></div>
  </section>
 </>;
}
