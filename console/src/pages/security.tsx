import { useEffect, useState } from "react";
import { api, when } from "../api";
import { navigate, useLocation } from "../nav";

export type Result = { name:string; source:string; required:boolean; enforced:boolean; ok:boolean|null; detail?:string;
 /** Fails, and takes access away only from then on. */
 grace_until?:number|null };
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
 const failed=n.health.filter(r=>r.ok===false&&r.enforced);
 if(failed.some(r=>!r.grace_until))return "Failing";
 if(failed.length)return "In grace period";
 if(n.health.some(r=>r.ok===false))return "Report only";
 if(n.health.some(r=>r.ok==null))return "Awaiting report";
 return n.health.length?"Compliant":"No checks";
}
export function State({value}:{value:string}){
 const tone=["Quarantined","Failing","Failed","Blocked"].includes(value)?"revoked": ["Report only","In grace period"].includes(value)?"pending": ["Passed","Compliant","Online","Allowed"].includes(value)?"approved":"";
 return <span className={"badge "+tone}>{value}</span>;
}
/** When the page last heard from the controller; pages that show it refresh by themselves. */
export function Updated({time}:{time?:number}){
 return <span className="small muted">{time && "Updated "+new Date(time*1000).toLocaleTimeString()}</span>;
}
export function DeviceName({node}:{node:Node}){
 return <div><span className={node.online?"dot on":"dot"} title={node.online?"Online":"Offline"}/>
 <a href={"/devices?device="+node.id+"&tab=health"}>{node.name}</a><div className="small muted">{node.ip}</div></div>
}
export function Issues({node}:{node:Node}){
 const failed=node.health.filter(r=>!r.ok);
 return <div>{node.quarantine || failed.map(r=>r.name+(r.ok!==false?" (not reported)":!r.enforced?" (report only)":r.grace_until?" (limits access from "+when(r.grace_until)+")":"")).join(", ") || (node.health.length?"All checks passed":"No applicable checks")}
 <div className="muted small">{node.reported?"Client report "+when(node.reported):node.os}</div></div>;
}

export function useParams(){
 const {pathname,params}=useLocation();
 function change(fields:Record<string,string>,replace=false){
   const next=new URLSearchParams(params);
   Object.entries(fields).forEach(([k,v])=>v?next.set(k,v):next.delete(k));
   navigate(pathname+(next.size?"?"+next:""),replace);
 }
 return {params,change};
}
