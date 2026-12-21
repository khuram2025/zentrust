import {useEffect,useState} from "react";
import {useLocation} from "../nav";
import {api, AuditEntry,PostureCheck,when} from "../api";
import {Err,Page,useLoad} from "../ui";
import {Icon} from "../icons";
import {Node,Snapshot,useSecurity} from "./security";
import {ordered,link} from "./Topology";
import {advice,Picker} from "./Recovery";

const prompts=[
 "Why is access blocked?", "Which software needs attention?", "How is this peer connected?",
 "Which devices are failing checks?", "What changed recently?", "What happens if I isolate this device?"
];
type Answer={question:string;title:string;lines:string[];next:string;url:string;label:string;local:boolean;at:number};
type Intent={intent:string|null;local:boolean};

const needs=(s:string,n:number)=>n+" "+s+(n===1?" needs":"s need")+" attention";
async function explain(question:string,model:Intent,s:Snapshot,n:Node,b:Node|undefined,checks:PostureCheck[]):Promise<Answer>{
 const answer=(title:string,lines:string[],next:string,url:string,label:string)=>({title,lines,next,url,label,local:model.local,at:s.at,question});
 const d=ordered(s.devices);
 const pair=b?link(n,b,s.at):null;
 const failed=d.flatMap(a=>a.health.filter(h=>h.ok!==true).map(h=>({a,h,c:checks.find(c=>c.name===h.name)})));
 const steps=(a:Node)=>failed.filter(r=>r.a.id===a.id).map(r=>r.h.name+" · "+advice(r.c));
 switch(model.intent){
  case "A":{
   const isolated=[n,b].find(a=>a?.quarantine);
   if(isolated)return answer(isolated.name+" is quarantined",[isolated.quarantine!,...steps(isolated)],
     "Correct the failed requirements and request a recheck. An administrative hold needs a separate release.",
     "/recovery?device="+isolated.id,"Review remediation");
   const grants=b?n.peers?.[b.id]?.outbound||[]:[];
   const lines=grants.map(g=>g.net+" · "+g.ports.join(", ")+(g.until?" until "+when(g.until):""));
   const path="/firewall?mode=devices&src=device:"+n.id+"&dst=device:"+b?.id;
   return answer(n.name+" → "+(b?.name||"no destination"),[
     ...(!n.online||!b?.online?["One or both endpoints are offline."]:[]),
     ...(lines.length?lines:["No current outbound grant matches this pair."]),...steps(n)],
     lines.length?"Only the listed destinations and protocols are permitted. Check the observed path and the destination firewall if a permitted service fails.":"Review matching rules, group membership and health conditions before proposing a change.",path,"Review matrix");
  }
  case "B":{
   const apps=checks.filter(c=>c.spec.kind==="software"||c.spec.kind==="client_version");
   const entries=d.flatMap(a=>apps.flatMap(c=>{
    const r=a.health.find(h=>h.name===c.name);
    if(!r||!(c.spec.kind==="software"||c.spec.kind==="client_version"))return [];
    return [{ok:r.ok,line:a.name+" · "+(c.spec.kind==="software"?c.spec.name:"Agent")+" · "+(r.ok?"Pass":r.ok===null?"Waiting":"Fail")+" · "+(r.detail||"No report")+" · minimum "+(c.spec.min||"installed")}];
   }));
   return answer(needs("software check",entries.filter(x=>!x.ok).length),entries.map(x=>x.line),
    "These results compare against configured minimums. Review publisher advisories separately for patch currency.","/device-health","Review requirements");
  }
  case "C":return answer(n.name+" · "+(pair?.state||"No peer selected"),[
    "Direct round trip · "+(pair?.rtt||"unavailable"),
    "Last path report · "+when(n.observation?.at),
    "Approved subnets · "+(n.routes.join(", ")||"none")],
    pair?.state==="Direct"?"Check both directions and handshake ages for intermittent connectivity.":pair?.state==="Relay selected"?"Compare path reports on both devices and verify approved UDP connectivity.":"Check device connectivity, agent support and effective permissions.",
    "/topology?device="+n.id+"&scope=all&peer="+(b?.id||""),"Inspect paths");
  case "D":return answer(failed.length?needs("check",failed.length):"All reported checks pass",
   [...failed.map(({a,h,c})=>a.name+" · "+h.name+" · "+(h.detail||"Awaiting report")+" · "+advice(c)),
    ...d.filter(a=>!a.health.length).map(a=>a.name+" · No applicable checks")],
   "Review the affected device and verify a fresh result after correction.","/recovery?device="+(failed[0]?.a.id||n.id),"Review health");
  case "E":{
   const events=await api.get<AuditEntry[]>("/audit?category=access,device&limit=10&search="+n.id);
   return answer(n.name+" · Recent activity",events.map(e=>"#"+e.seq+" · "+when(e.at)+" · "+e.action),
    "Investigate repeated isolation or unexpected grants. Controller events cannot establish unusual traffic volume.","/audit-trail?q="+n.id,"Inspect evidence");
  }
  case "F":{
   if(!/quarantin|isolat/i.test(question))return answer("Preview a policy",["Select a rule, health requirement or device in the simulator."],"Compare proposed permissions before saving changes.","/simulator","Open simulator");
   const preview=await api.post<{affected:string[];before:number;after:number}>("/security/simulate",{kind:"quarantine",device:n.id});
   return answer("Quarantine preview · "+n.name,["Allowed directions across the mesh · "+preview.before+" → "+preview.after,"Affected · "+(preview.affected.join(", ")||"none")],"Review the exact grants in the simulator. No device was changed.","/simulator?device="+n.id,"Review impact");
  }
  default:return answer("Choose a mesh security topic",prompts,"I can explain permissions, compliance, activity, routes and policy impact.","/overview","View dashboard");
 }
}

export default function Assistant(){
 const {data,error,devices}=useSecurity();
 const checks=useLoad(()=>api.get<PostureCheck[]>("/posture-checks"));
 const {params}=useLocation();
 const linked=params.get("device")||"",linkedPeer=params.get("peer")||"";
 const [src,source]=useState(linked);
 const [dst,target]=useState(linkedPeer);
 useEffect(()=>{source(linked);target(linkedPeer)},[linked,linkedPeer]);
 const nodes=ordered(devices);
 const n=nodes.find(a=>a.id===src)||nodes[0];
 const peers=nodes.filter(a=>a!==n);
 const b=peers.find(a=>a.id===dst)||peers[0];
 const [q,question]=useState("");
 const [response,set]=useState<Answer|null>(null);
 const [busy,wait]=useState(false);
 const [problem,err]=useState<string|null>(null);
 async function ask(prompt:string){
  if(!data||!n||busy||!prompt.trim())return;
  wait(true);set(null);err(null);
  try{
    const [model,snap,policies]=await Promise.all([api.post<Intent>("/security/ask",{question:prompt}),api.get<Snapshot>("/security"),api.get<PostureCheck[]>("/posture-checks")]);
    const matches=ordered(snap.devices).map(a=>({a,index:prompt.toLowerCase().indexOf(a.name.toLowerCase())})).filter(v=>v.index>=0).sort((x,y)=>x.index-y.index);
    const from=matches[0]?.a||snap.devices.find(a=>a.id===n.id);
    if(!from)throw Error("Device no longer available");
    const to=matches[1]?.a||snap.devices.find(a=>a.id===b?.id&&a!==from)||snap.devices.find(a=>a!==from&&a.state==="approved");
    source(from.id);target(to?.id||"");
    set(await explain(prompt,model,snap,from,to,policies));question("");
  }catch(e){err((e as Error).message)}
  finally{wait(false)}
 }
 return <Page title="Security assistant" actions={<span className="sec-state gray">Read-only</span>}>
  <Err msg={problem||error||checks.error}/>
  {n&&<div className="sec ops-ai">
   <div className="sec-line"><fieldset className="ops-controls" disabled={busy}>
    <Picker current={n} nodes={nodes} select={v=>{source(v);target("");set(null)}}/>
    {b&&<label>Peer <select aria-label="Peer" value={b.id} onChange={e=>{target(e.target.value);set(null)}}>{peers.map(a=><option key={a.id} value={a.id}>{a.name}</option>)}</select></label>}
   </fieldset></div>
   <section className="sec-box">
    <div className="row"><Icon name="assistant" size={22}/><h2>Investigate the mesh</h2></div>
    <div className="ops-note">The local model interprets questions. Answers use controller evidence and cannot apply changes. Keep passwords and secrets out of questions.</div>
    <div className="ops-prompts">{prompts.map(t=><button className="ghost" key={t} disabled={busy} onClick={()=>ask(t)}>{t}</button>)}</div>
    <form className="ops-question" onSubmit={e=>{e.preventDefault();void ask(q.trim())}}>
      <input aria-label="Security question" maxLength={400} value={q} placeholder="Ask about access, health or recent activity…" onChange={e=>question(e.target.value)}/>
      <button disabled={busy||!q.trim()}>Ask</button>
    </form>
   </section>
   {busy&&<p role="status">Checking current evidence…</p>}
   {response&&<section className="sec-box ops-answer" aria-live="polite">
    <div className="sec-line"><small>{response.local?"Local AI · Qwen 2.5":"Model unavailable · Guided lookup"} · {when(response.at)}</small><a href={response.url}>{response.label} →</a></div>
    <p>{response.question}</p><h2>{response.title}</h2>
    {response.lines.map((line,i)=><div key={i}>{line}</div>)}
    <div className="sec-preview">{response.next}</div>
   </section>}
  </div>}
 </Page>;
}
