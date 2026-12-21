import {api,Rule} from "../api";
import {Err,Page,useLoad} from "../ui";
import {Node,DeviceName,Refresh,useSecurity,useParams} from "./security";

type Zone={key:string;name:string;members:Node[]};
function evaluatePair(src:Zone,dst:Zone){
 const pairs=src.members.flatMap(from=>dst.members.filter(to=>to.id!==from.id).map(to=>{
   const grants=from.peers?.[to.id]?.outbound||[];
   const ports=[...new Set(grants.flatMap(g=>g.ports))].sort().join(", ");
   return {from,to,grants,ports};
 }));
 const allowed=pairs.filter(p=>p.grants.length);
 const mixed=allowed.length!==pairs.length || new Set(allowed.map(p=>p.ports)).size>1;
 const routed=allowed.some(p=>p.grants.some(g=>g.net!==p.to.ip+"/32"));
 const label=!pairs.length?"—":!allowed.length?"Blocked":mixed?"Mixed":routed?"Routed":allowed[0].ports==="icmp"?"ICMP only":allowed[0].ports || "Allowed";
 return {pairs,allowed,label,tone:!pairs.length?"":!allowed.length?"deny":mixed||routed?"mixed":"allow"};
}

export default function Matrix({canEdit}:{canEdit:boolean}){
 const {params,change}=useParams();
 const security=useSecurity();
 const rules=useLoad(()=>api.get<Rule[]>("/rules"),[security.data?.at]);
 const networks=useLoad(()=>api.get<{id:string;name:string}[]>("/networks"),[security.data?.at]);
 const nodes=security.devices.filter(n=>n.state==="approved").sort((a,b)=>a.name.localeCompare(b.name));
 const deviceMode=params.get("mode")==="devices";
 const zones:Zone[]=deviceMode?nodes.map(n=>({key:"device:"+n.id,name:n.name,members:[n]})):
 (networks.data||[]).map(n=>({key:"network:"+n.id,name:n.name,members:nodes.filter(d=>d.networks?.[n.id])}));
 const ungrouped=nodes.filter(n=>!Object.keys(n.networks||{}).length);
 if(!deviceMode&&ungrouped.length)zones.push({key:"ungrouped",name:"Ungrouped",members:ungrouped});
 const src=zones.find(z=>z.key===params.get("src")),dst=zones.find(z=>z.key===params.get("dst"));
 const pair=src&&dst?evaluatePair(src,dst):null;
 const has=(n:Node,s:string[])=>s.some(v=>n.selectors?.includes(v));
 const related=(r:Rule)=>!pair||pair.pairs.some(p=>has(p.from,r.src)&&(has(p.to,r.dst)||r.dst.some(net=>p.grants.some(g=>net==="net:"+g.net))));
 const rows=(rules.data||[]).filter(related).filter(r=>[r.name,...r.src,...r.dst,...r.ports,...r.require_posture].join(" ").toLowerCase().includes((params.get("q")||"").toLowerCase()));
 const label=(s:string)=>zones.find(z=>z.key===s)?.name||nodes.find(n=>"device:"+n.id===s)?.name||networks.data?.find(n=>"network:"+n.id===s)?.name||s;
 const windowSize=16;
 const first=Math.max(0,Math.min(Number(params.get("offset"))||0,Math.floor(Math.max(0,zones.length-1)/windowSize)*windowSize));
 const across=Math.max(0,Math.min(Number(params.get("col"))||0,Math.floor(Math.max(0,zones.length-1)/windowSize)*windowSize));
 const sources=zones.slice(first,first+windowSize), destinations=zones.slice(across,across+windowSize);
 return <Page title="Firewall matrix" actions={<Refresh time={security.data?.at} reload={security.reload}/>}>
  <Err msg={security.error||rules.error||networks.error}/>
  <div className="sec">
   <div className="sec-line"><div className="sec-segment">
     {["Networks","Devices"].map((title,i)=><button className="ghost" key={title} aria-pressed={deviceMode===!!i}
       onClick={()=>change({mode:i?"devices":"",src:"",dst:"",q:"",offset:"",col:""})}>{title}</button>)}
    </div><a href="/firewall-rules">Manage access rules →</a></div>
   <section className="sec-box">
    <div className="sec-line"><h2>Source ↓ &nbsp; Destination →</h2><span className="small muted">Effective permissions · Approved devices</span></div>
    {zones.length>windowSize&&<div className="row wrap">{["offset","col"].map((key,i)=><label key={key}>{i?"Columns":"Rows"}
      <select value={i?across:first} onChange={e=>change({[key]:e.target.value})}>
       {zones.map((z,j)=>j%windowSize===0&&<option value={j} key={j}>{z.name} … {zones[Math.min(j+windowSize,zones.length)-1].name}</option>)}
      </select></label>)}</div>}
    <div className="sec-scroll"><table className="zone-grid"><thead><tr>
      <th><button className="link" onClick={()=>change({src:"",dst:"",q:""})}>All policies</button></th>
      {destinations.map(z=><th key={z.key}>{z.name}</th>)}</tr></thead>
      <tbody>{sources.map(a=><tr key={a.key}><th>{a.name}<small>{a.members.length} {a.members.length===1?"device":"devices"}</small></th>
       {destinations.map(b=>{
         const m=evaluatePair(a,b);
         return <td key={b.key}><button className={"ghost "+m.tone} disabled={!m.pairs.length}
          aria-label={a.name+" to "+b.name+" · "+m.label} aria-pressed={src===a&&dst===b}
          onClick={()=>change({src:a.key,dst:b.key,q:""})}>{m.label}{m.pairs.length>1&&<small>{m.allowed.length}/{m.pairs.length} directions</small>}</button></td>;
       })}</tr>)}</tbody>
    </table></div>
    <div className="sec-line small muted"><span>Self connections excluded · Mixed means permissions differ across device pairs.</span>
     <span>Policy only · Traffic volume is not measured here</span></div>
   </section>
   {src&&dst&&pair&&<section className="sec-box">
     <div className="sec-line"><h2>{src.name} → {dst.name}</h2>
      {canEdit&&src.key!=="ungrouped"&&dst.key!=="ungrouped"&&<a className="button" href={"/firewall-rules?"+new URLSearchParams({from:src.key,to:dst.key})}>Create rule</a>}
     </div>
     <div className="sec-scroll"><table><thead><tr><th>Source</th><th>Destination</th><th>Effective access</th><th>Health conditions</th></tr></thead>
      <tbody>{pair.pairs.map(({from,to,grants})=><tr key={from.id+to.id}><td><DeviceName node={from}/></td><td><DeviceName node={to}/></td>
       <td>{grants.length?grants.map((g,i)=><div key={i}>{g.ports.join(", ")} · {g.net}{g.until?" until "+new Date(g.until*1000).toLocaleString():""}</div>):
        <span className="sec-state red">Blocked</span>}</td>
       <td>{[from,to].filter(n=>n.quarantine).map(n=><div key={n.id}>{n.name} · {n.quarantine}</div>)}
       {!from.quarantine&&!to.quarantine&&(from.health.filter(h=>!h.ok).map(h=>h.name).join(", ")||(grants.length?"No failing source checks":"No applicable grant"))}
       <div><a href={"/activity?category=access&q="+from.id}>Access history</a></div></td>
      </tr>)}</tbody></table></div>
   </section>}
   <div className="sec-line"><h2>{pair?"Related access rules":"All access rules"} · {rows.length}</h2>
   <input type="search" aria-label="Search rules" placeholder="Search policies" value={params.get("q")||""} onChange={e=>change({q:e.target.value},true)}/></div>
   <div className="sec-scroll"><table><thead><tr><th>Name</th><th>Action</th><th>Source</th><th>Destination</th><th>Ports</th><th>Checks</th></tr></thead>
    <tbody>{rows.map(r=><tr key={r.id}><td>{r.name}<div className="muted small">{r.status}</div></td>
      <td>{r.action}{r.remediation&&" · remediation"}</td><td>{r.src.map(label).join(", ")}</td><td>{r.dst.map(label).join(", ")}</td>
      <td>{r.ports.join(", ")}</td><td>{r.require_posture.join(", ")||"—"}</td></tr>)}</tbody></table></div>
    {!rows.length&&<p className="empty">No matching rules.</p>}
   </div>
 </Page>;
}
