import {useEffect,useState} from "react";
import {api,AuditEntry,when} from "../api";
import {Err,Page,Panel} from "../ui";
import {useParams} from "./security";

const groups=[
 ["","All activity"],["access","Access decisions"],["rule,posture,network,change","Policy changes"],
 ["device","Device events"],["access,device,posture","Health & access"],["user,auth,session","Identity"]
];
function details(e:AuditEntry){
 const d=e.detail as Record<string,unknown>|null;
 if(!d)return "";
 if(e.action.startsWith("access.")){
   const changes=["added","removed","modified"].map(k=>Array.isArray(d[k])&&d[k].length?k+" "+d[k].join(", "):"");
   return [d.reason, ...changes, String(d.peer_count)+" peers"].filter(Boolean).join(" · ");
 }
 if(e.action==="device.posture"&&Array.isArray(d.failed))return d.failed.length?"Failed · "+d.failed.join(", "):"No reported failures";
 if(d.description)return String(d.description);
 return Object.keys(d).length?JSON.stringify(e.detail).slice(0,110):"—";
}
export default function Audit(){
 const {params,change}=useParams();
 const q=params.get("q")||"",category=params.get("category")||"",days=Number(params.get("days"))||0;
 const [events,setEvents]=useState<AuditEntry[]>([]);
 const [error,setError]=useState<string|null>(null);
 const [verified,setVerified]=useState("");
 const [entry,setEntry]=useState<AuditEntry|null>(null);
 const [rev,setRev]=useState(0);
 const [busy,setBusy]=useState(false);
 const [pages,setPages]=useState<number[]>([]);
 const before=pages[pages.length-1];
 useEffect(()=>{
   let live=true;
   let loading=false;
   setBusy(true);
   const load=async()=>{
    if(loading)return;
    loading=true;
    try{
      const search=new URLSearchParams({search:q,category,limit:"51"});
      if(days)search.set("since",String(Math.floor(Date.now()/1000)-days*86400));
      if(before)search.set("before",String(before));
      const rows=await api.get<AuditEntry[]>("/audit?"+search);
      if(live){setEvents(rows);setError(null);}
    }catch(e){if(live)setError((e as Error).message);}
    finally{loading=false;if(live)setBusy(false);}
   };
   const t=setTimeout(load,180),timer=setInterval(()=>{if(!before&&!document.hidden)void load()},10000);
   return ()=>{live=false;clearTimeout(t);clearInterval(timer)};
 },[q,category,days,before,rev]);
 useEffect(()=>{setPages([])},[q,category,days]);
 async function verify(){
  try{
   const r=await api.get<{entries:number;broken_at:number|null}>("/audit/verify");
   setVerified(r.broken_at===null?"Intact · "+r.entries+" entries verified":"Broken chain at "+r.broken_at);
  }catch(e){setError((e as Error).message)}
 }
 return <Page title="Activity logs" actions={<button className="ghost" onClick={verify}>Verify chain</button>}
  panel={entry&&<Panel title={"Event #"+entry.seq} sub={when(entry.at)} onClose={()=>setEntry(null)}>
    <h3>{entry.action}</h3><p>{entry.actor}</p><p>{entry.target}</p>
    <pre className="sec-json">{JSON.stringify(entry.detail,null,2)}</pre>
    {entry.action.startsWith("access.")&&<a href={"/devices?device="+entry.target+"&tab=health"}>Device health</a>}
  </Panel>}>
  <Err msg={error}/>
  {verified&&<p className={verified.startsWith("Intact")?"ok":"error"}>{verified}</p>}
  <div className="sec">
   <div className="sec-line">
    <div className="row wrap">
     <input type="search" aria-label="Search activity" placeholder="Device, policy, actor or detail" value={q} onChange={e=>change({q:e.target.value},true)}/>
     <select aria-label="Activity category" value={category} onChange={e=>change({category:e.target.value})}>{groups.map(([id,title])=><option key={id} value={id}>{title}</option>)}</select>
     <select aria-label="Time range" value={days} onChange={e=>change({days:e.target.value})}>
      <option value="0">All time</option><option value="1">24 hours</option><option value="7">7 days</option><option value="30">30 days</option>
     </select>
     <button className="link" onClick={()=>change({category:"",days:"",q:""})}>Clear</button>
    </div>
    <button className="ghost" onClick={()=>setRev(rev+1)}>Refresh</button>
   </div>
   <div className="small muted">Controller events and changes to effective permissions · Select an event for the full record.</div>
   <div className="sec-scroll"><table className="compact"><thead><tr><th>When</th><th>Event</th><th>Actor</th><th>Target</th><th>Details</th></tr></thead>
   <tbody>{events.slice(0,50).map(e=><tr key={e.seq}>
    <td>{when(e.at)}</td><td><button className="link" onClick={()=>setEntry(e)}>{e.action}</button></td>
    <td>{e.actor}</td><td>{String((e.detail as {device?:string})?.device||e.target||"—")}</td>
    <td>{details(e)}</td></tr>)}</tbody></table></div>
    {!events.length&&<p className="empty">{busy?"Loading events…":"No events match these filters."}</p>}
    <div className="sec-line">
     <button className="ghost" disabled={busy||!pages.length} onClick={()=>setPages(pages.slice(0,-1))}>Newer</button>
     <span>Page {pages.length+1}</span>
     <button className="ghost" disabled={busy||events.length<=50} onClick={()=>setPages([...pages,events[49].seq])}>Older</button>
    </div>
  </div>
 </Page>;
}
