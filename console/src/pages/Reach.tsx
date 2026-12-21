import {Err} from "../ui";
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

/** Who can reach whom: the effective result of every firewall rule, by network or by device. */
export default function Reach({canEdit,networks}:{canEdit:boolean;networks:{id:string;name:string}[]}){
 const {params,change}=useParams();
 const security=useSecurity();
 const nodes=security.devices.filter(n=>n.state==="approved").sort((a,b)=>a.name.localeCompare(b.name));
 const deviceMode=params.get("mode")==="devices";
 const zones:Zone[]=deviceMode?nodes.map(n=>({key:"device:"+n.id,name:n.name,members:[n]})):
 networks.map(n=>({key:"network:"+n.id,name:n.name,members:nodes.filter(d=>d.networks?.[n.id])}));
 const ungrouped=nodes.filter(n=>!Object.keys(n.networks||{}).length);
 if(!deviceMode&&ungrouped.length)zones.push({key:"ungrouped",name:"Ungrouped",members:ungrouped});
 const src=zones.find(z=>z.key===params.get("src")),dst=zones.find(z=>z.key===params.get("dst"));
 const pair=src&&dst?evaluatePair(src,dst):null;
 const windowSize=16;
 const first=Math.max(0,Math.min(Number(params.get("offset"))||0,Math.floor(Math.max(0,zones.length-1)/windowSize)*windowSize));
 const across=Math.max(0,Math.min(Number(params.get("col"))||0,Math.floor(Math.max(0,zones.length-1)/windowSize)*windowSize));
 const sources=zones.slice(first,first+windowSize), destinations=zones.slice(across,across+windowSize);
 return <div className="sec">
   <Err msg={security.error}/>
   <div className="sec-line"><div className="sec-segment">
     {["Networks","Devices"].map((title,i)=><button className="ghost" key={title} aria-pressed={deviceMode===!!i}
       onClick={()=>change({mode:i?"devices":"",src:"",dst:"",offset:"",col:""})}>{title}</button>)}
    </div><Refresh time={security.data?.at} reload={security.reload}/></div>
   <section className="sec-box">
    <div className="sec-line"><h2>Source ↓ &nbsp; Destination →</h2><span className="small muted">Effective access · Approved devices</span></div>
    {zones.length>windowSize&&<div className="row wrap">{["offset","col"].map((key,i)=><label key={key}>{i?"Columns":"Rows"}
      <select value={i?across:first} onChange={e=>change({[key]:e.target.value})}>
       {zones.map((z,j)=>j%windowSize===0&&<option value={j} key={j}>{z.name} … {zones[Math.min(j+windowSize,zones.length)-1].name}</option>)}
      </select></label>)}</div>}
    <div className="sec-scroll"><table className="zone-grid"><thead><tr>
      <th>{pair&&<button className="link" onClick={()=>change({src:"",dst:""})}>Clear selection</button>}</th>
      {destinations.map(z=><th key={z.key}>{z.name}</th>)}</tr></thead>
      <tbody>{sources.map(a=><tr key={a.key}><th>{a.name}<small>{a.members.length} {a.members.length===1?"device":"devices"}</small></th>
       {destinations.map(b=>{
         const m=evaluatePair(a,b);
         return <td key={b.key}><button className={"ghost "+m.tone} disabled={!m.pairs.length}
          aria-label={a.name+" to "+b.name+" · "+m.label} aria-pressed={src===a&&dst===b}
          onClick={()=>change({src:a.key,dst:b.key})}>{m.label}{m.pairs.length>1&&<small>{m.allowed.length}/{m.pairs.length} directions</small>}</button></td>;
       })}</tr>)}</tbody>
    </table></div>
    {!zones.length&&<p className="empty">{security.data?"No approved devices yet.":"Loading devices…"}</p>}
    <div className="sec-line small muted"><span>Self connections excluded · Mixed means access differs across device pairs.</span>
     <span>Rules only · Traffic volume is not measured here</span></div>
   </section>
   {src&&dst&&pair&&<section className="sec-box">
     <div className="sec-line"><h2>{src.name} → {dst.name}</h2>
      {canEdit&&src.key!=="ungrouped"&&dst.key!=="ungrouped"&&<a className="button" href={"/policy?"+new URLSearchParams({from:src.key,to:dst.key})}>Create rule</a>}
     </div>
     <div className="sec-scroll"><table><thead><tr><th>Source</th><th>Destination</th><th>Effective access</th><th>Health checks</th></tr></thead>
      <tbody>{pair.pairs.map(({from,to,grants})=><tr key={from.id+to.id}><td><DeviceName node={from}/></td><td><DeviceName node={to}/></td>
       <td>{grants.length?grants.map((g,i)=><div key={i}>{g.ports.join(", ")} · {g.net}{g.until?" until "+new Date(g.until*1000).toLocaleString():""}</div>):
        <span className="badge revoked">Blocked</span>}</td>
       <td>{[from,to].filter(n=>n.quarantine).map(n=><div key={n.id}>{n.name} · {n.quarantine}</div>)}
       {!from.quarantine&&!to.quarantine&&(from.health.filter(h=>!h.ok).map(h=>h.name).join(", ")||(grants.length?"No failing source checks":"No applicable grant"))}
       <div><a href={"/monitor?tab=activity&category=access&q="+from.id}>Access history</a></div></td>
      </tr>)}</tbody></table></div>
   </section>}
 </div>;
}

