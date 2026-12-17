import { useEffect, useState } from "react";
import { api, when } from "../api";
import "./security.css";
import "./operations.css";

export type Result = { name:string; source:string; required:boolean; ok:boolean|null; detail?:string };
export type Grant = {net:string;ports:string[];until?:number};
export type Sample={peer:string;direct:boolean;rtt_us:number|null;tx:number;rx:number;handshake_secs:number|null};
export type Node = {
 routes:string[];advertised:string[];
 observation?:{at:number;links:Sample[];pending:[string,number]|null;completed:[string,number]|null}|null;
 id:string; name:string; os:string; state:string; ip:string; online:boolean; agent:string;
 tags:string[]; selectors:string[]|null; networks:Record<string,string>|null; quarantine:string|null;
 health:Result[]; reported:number|null;
 peers:Record<string,{inbound:Grant[];outbound:Grant[]}>|null
};
export type Snapshot={at:number;devices:Node[];interval:number};

export function useSecurity(period=8000){
 const [data,setData]=useState<Snapshot|null>(null);
 const [error,setError]=useState<string|null>(null);
 const [revision,setRevision]=useState(0);
 useEffect(()=>{
   let live=true, busy=false;
   async function refresh(){
     if(busy)return;
     busy=true;
     try{
       const snapshot=await api.get<Snapshot>("/security");
       if(live){setData(snapshot);setError(null);}
     }catch(e){if(live)setError((e as Error).message);}
     finally{busy=false;}
   }
   void refresh();
   const poll=setInterval(()=>{if(!document.hidden)void refresh()},period);
   return ()=>{live=false;clearInterval(poll)};
 },[revision,period]);
 return {data,error,reload:()=>setRevision(x=>x+1),devices:data?.devices??[]};
}
export function status(n:Node){
 if(n.quarantine)return "Quarantined";
 if(n.state!=="approved")return n.state==="pending"?"Pending":"Revoked";
 if(n.health.some(r=>r.ok===false))return "Failing";
 if(n.health.some(r=>r.ok==null))return "Awaiting report";
 return n.health.length?"Compliant":"No checks";
}
export function State({value}:{value:string}){
 const tone=["Quarantined","Failing","Failed","Blocked"].includes(value)?"red": ["Passed","Compliant","Online","Allowed"].includes(value)?"green":"gray";
 return <span className={"sec-state "+tone}>{value}</span>;
}
export function Refresh({time,reload}:{time?:number;reload:()=>void}){
 return <div className="row"><span className="small muted sec-time">{time && "Updated "+new Date(time*1000).toLocaleTimeString()}</span>
 <button className="ghost" onClick={reload}>Refresh</button></div>
}
export function DeviceName({node}:{node:Node}){
 return <div><span className={node.online?"dot on":"dot"} title={node.online?"Online":"Offline"}/>
 <a href={"/devices?device="+node.id+"&tab=health"}>{node.name}</a><div className="small muted">{node.ip}</div></div>
}
export function Issues({node}:{node:Node}){
 const failed=node.health.filter(r=>!r.ok);
 return <div>{node.quarantine || failed.map(r=>r.name).join(", ") || (node.health.length?"All checks passed":"No applicable checks")}
 <div className="muted small">{node.reported?"Agent report "+when(node.reported):node.os}</div></div>;
}

export function useParams(){
 const [params,set]=useState(()=>new URLSearchParams(location.search));
 useEffect(()=>{
   const back=()=>set(new URLSearchParams(location.search));
   window.addEventListener("popstate",back);
   return ()=>window.removeEventListener("popstate",back);
 },[]);
 function change(fields:Record<string,string>,replace=false){
   const next=new URLSearchParams(params);
   Object.entries(fields).forEach(([k,v])=>v?next.set(k,v):next.delete(k));
   const url=location.pathname+(next.size?"?"+next:"");
   if(replace)history.replaceState(null,"",url);else history.pushState(null,"",url);
   set(next);
 }
 return {params,change};
}
