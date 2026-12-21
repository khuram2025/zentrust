import { Err, Page, Empty } from "../ui";
import {when} from "../api";
import {Icon} from "../icons";
import {DeviceName,Node,Refresh,useParams,useSecurity} from "./security";

export function link(a:Node,b:Node,now:number){
 const sample=a.observation?.links.find(s=>s.peer===b.id);
 const fresh=!!sample&&a.online&&now-(a.observation?.at||0)<20;
 const connected=!!a.peers?.[b.id];
 const state=!connected?"Blocked":!a.online||!b.online?"Offline":!sample?"Unreported":!fresh?"Stale":sample.direct?"Direct":"Relay selected";
 return {state,sample:fresh&&connected?sample:null,
  rtt:state==="Direct"&&sample?.rtt_us!=null?(sample.rtt_us/1000).toFixed(2)+" ms":"—"};
}
function size(b:number){
 const unit=Math.min(4,Math.floor(Math.log2(Math.max(b,1))/10));
 return (b/1024**unit).toFixed(unit?1:0)+" "+["B","KiB","MiB","GiB","TiB"][unit];
}
export function ordered(nodes:Node[]){
 return nodes.filter(n=>n.state==="approved").sort((a,b)=>Number(!!b.observation?.at)-Number(!!a.observation?.at)||a.name.localeCompare(b.name));
}
export default function Topology(){
 const {params,change}=useParams();
 const {data,devices,reload,error}=useSecurity(5000);
 const nodes=ordered(devices);
 const source=nodes.find(n=>n.id===params.get("device"))||nodes[0];
 const filter=params.get("scope")||"peers";
 const targets=source?nodes.filter(n=>n!==source&&(filter==="all"||source.peers?.[n.id])):[];
 const selected=targets.find(n=>n.id===params.get("peer"))||targets[0];
 const t=data?.at||0;
 const paths=targets.map(n=>({n,...link(source,n,t)}));
 return <Page title="Topology" actions={<Refresh time={t} reload={reload}/>}>
  <Err msg={error}/>
  {data&&source?<div className="sec">
   <div className="sec-line">
    <label>View from <select aria-label="Source device" value={source.id} onChange={e=>change({device:e.target.value,peer:""})}>
     {nodes.map(n=><option key={n.id} value={n.id}>{n.name}</option>)}</select></label>
    <div className="sec-segment">{["peers","all"].map(k=><button key={k} className="ghost" aria-pressed={filter===k} onClick={()=>change({scope:k,peer:""})}>{k==="peers"?"Allowed peers":"All devices"}</button>)}</div>
   </div>
   <section className="sec-box">
    <div className="sec-line"><h2>Mesh paths</h2><small className="muted">{source.observation?.at?"Reported "+when(source.observation.at):"Awaiting telemetry · Requires client 0.0.29+"}</small></div>
    <div className="ops-map">
     <div className="ops-origin"><Icon name="devices" size={30}/><strong>{source.name}</strong><span>{source.ip}</span><small>{source.online?"Online":"Offline"} · {Object.values(source.networks||{}).join(", ")||"Ungrouped"}</small></div>
     <div>{paths.map(({n,state,rtt})=><div key={n.id} className={"ops-path "+(state==="Direct"?"direct":state==="Blocked"?"blocked":"unknown")}>
       <div><span>{state}{rtt!=="—"&&" · "+rtt}</span></div>
       <button className="ghost" aria-pressed={n===selected} onClick={()=>change({peer:n.id})}><Icon name="devices" size={19}/><span>{n.name}<small>{n.ip}</small></span></button>
      </div>)}
      {!targets.length&&<p className="empty">{source.quarantine||"No peers permitted by the current firewall rules."}</p>}</div>
    </div>
    <div className="sec-line small muted"><span>Direct latency uses authenticated discovery probes. A relay selection alone does not confirm delivery.</span></div>
   </section>
   {selected&&<section className="sec-box">
    <div className="sec-line"><h2>{source.name} ↔ {selected.name}</h2><a href={"/policy?tab=reach&mode=devices&src=device:"+source.id+"&dst=device:"+selected.id}>Inspect permissions</a></div>
    <div className="sec-scroll"><table><thead><tr><th>Reporting endpoint</th><th>Path</th><th>Round trip</th><th>Last handshake</th><th>Sent</th><th>Received</th></tr></thead>
    <tbody>{[source,selected].map(a=>{
     const {sample,state,rtt}=link(a,a===source?selected:source,t);
     return <tr key={a.id}><td><DeviceName node={a}/></td><td>{state}</td><td>{rtt}</td>
      <td>{sample?.handshake_secs!=null?sample.handshake_secs+" s ago":"—"}</td><td>{sample?size(sample.tx):"—"}</td><td>{sample?size(sample.rx):"—"}</td></tr>
    })}</tbody></table></div>
   </section>}
   <section className="sec-box"><h2>Subnet routes</h2>
    <div className="sec-scroll"><table><thead><tr><th>Gateway</th><th>Advertised</th><th>Approved</th><th>Reachable from this device</th></tr></thead>
     <tbody>{nodes.map(n=>{
       const nets=source.peers?.[n.id]?.outbound.filter(g=>g.net!==n.ip+"/32")||[];
       return <tr key={n.id}><td><a href={"/devices?device="+n.id+"&tab=access"}>{n.name}</a></td>
        <td>{n.advertised.join(", ")||"None"}</td><td>{n.routes.join(", ")||"None"}</td>
        <td>{n===source?"This device":nets.map(g=>g.net+" · "+g.ports.join(", ")).join(" / ")||"No subnet grant"}</td></tr>
     })}</tbody></table></div>
   </section>
  </div>:data?<Empty title="No approved devices yet" action={<a className="button" href="/devices">Open devices</a>}>Topology shows how each device reaches its peers: direct or through a relay, with round-trip times. Approve a device to see it here.</Empty>:<p>Loading topology…</p>}
 </Page>;
}
