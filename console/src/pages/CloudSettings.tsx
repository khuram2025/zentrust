import { useEffect, useState } from "react";
import { api } from "../api";
import { useLoad, Err, confirmAction } from "../ui";
import Maintenance from "./Maintenance";
import "./CloudSettings.css";

const endpoint="/v1/appliance/maintenance";
type Directory = {
  cloud?: boolean; paused?: boolean; connected: boolean; address: string;
  id?: string; seen?: number; plan?: string; status?: string; started?: number;
  until?: number; version?: string; networks?: string[]; requested?: number;
  ready?: number; clients?: number; traffic?: number;
};
type Snapshot = {
  state: string; ha?: boolean; message?: string; directory?: Directory;
  managed?: {enrolled?:boolean; tunnel?:boolean; lease?:number};
};
const date=(seconds?:number)=>seconds?new Date(seconds*1000).toLocaleString():"Waiting for registration";
export default function CloudSettings({tab}:{tab:string}){
  const {data,error,reload}=useLoad(()=>api.get<Snapshot>(endpoint));
  const [busy,setBusy]=useState(false);
  const [problem,setProblem]=useState("");
  useEffect(()=>{const t=setInterval(reload,data?.state==="busy"?1800:12000);return ()=>clearInterval(t)},[reload,data?.state]);
  const d=data?.directory;
  const now=Date.now()/1000;
  const live=d?.connected && (d.seen||0)>now-130;
  const remaining=Math.max(0,(d?.until||0)-now);
  const active=live&&d?.status==="Active"&&remaining>0;
  const state=d?.paused?"Paused":live?"Registered":d?.connected?"Heartbeat overdue":d?.cloud?"Waiting for Zentryc":"Local";
  async function command(action:string){
    if(action==="disconnect-controller"&&!await confirmAction({title:"Pause cloud connectivity?",
      body:"Cloud discovery, remote client connections and cloud update checks pause. Your trial clock continues.",action:"Pause",danger:true}))return;
    setProblem("");setBusy(true);
    try{await api.post(endpoint,{action});reload()}
    catch{setProblem("Could not start the action. Check your owner session and try again.")}
    finally{setBusy(false)}
  }
  function rows(fields:Record<string,string|number>){
    return <dl>{Object.entries(fields).map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>;
  }
  if(tab==="updates")return <Maintenance refresh={reload}/>;
  if(!data)return <Err msg={error||"Loading appliance status…"}/>;
  const locked=busy||data.state==="busy";
  return <section className="cloud-settings">
    <header><h2>{tab==="license"?"License details":tab==="cloud"?"Cloud connectivity":"Controller setup"}</h2>
      <span data-live={!!live}>{state}</span></header>
    {!d?.cloud&&<p>This controller uses {data.ha?"high availability":"local or managed provisioning"}. Open <a href="/system">Appliance</a> for its configuration.</p>}
    {tab==="controller"&&<>
      {rows({"Management address":d?.address||location.hostname,"Deployment":data.ha?"High availability":"Standalone","Controller ID":d?.id||"Pending","Installed version":d?.version||"See Appliance","Last check-in":date(d?.seen)})}
      <h3>Set up your first connection</h3>
      <ol><li>Create a <a href="/networks">network</a> and choose its device subnet.</li>
        <li>Enable discovery under Enrollment. Wait for the ID to appear under Cloud connectivity.</li>
        <li>Enter the ID in ZenTrust Connect. Verify and approve the request in <a href="/devices">Devices</a> and approve the network membership.</li></ol>
      <a href="/settings?tab=interfaces">Management address and interfaces →</a> · <a href="/system">Appliance status →</a></>}
    {tab==="cloud"&&d?.cloud&&<>
      {rows({"Service":"zentryc.com · outbound TCP 443","Client tunnel":active&&d.ready?"Connected · WSS":d.paused?"Paused":"Waiting for lease",
        "Tunnel slots":live?d.ready||0:0,"Connected clients":live?d.clients||0:0,"Device API transfer":((d.traffic||0)/1048576).toFixed(2)+" MiB",
        "Last heartbeat":date(d.seen),"Published networks":(d.networks?.length||0)+" / "+(d.requested||0)})}
      <p>{d.networks?.map(id=><code key={id}>{id} </code>)}</p>
      {live && (d.networks?.length||0)<(d.requested||0)&&<p role="alert">Some IDs are unavailable. Check the license and verify ownership before sharing an ID.</p>}
      <p>Discovery carries the encrypted device API. The management console stays private. Peer traffic follows the firewall rules.</p>
      <button disabled={locked} onClick={()=>command("refresh-registration")}>{d.paused?"Reconnect":"Check connection"}</button>{" "}
      {!d.paused&&<button className="ghost" disabled={locked} onClick={()=>command("disconnect-controller")}>Disconnect</button>}
      <p role="status">{locked?"Checking registration…":data.message}</p>
      {(!live&&!d.paused)&&<p>Confirm DNS, clock and HTTPS access. The appliance retries every 30 seconds.</p>}
    </>}
    {tab==="license"&&d?.cloud&&<>
      {rows({"Plan":d.plan==="Trial"?"Full trial · 15 days":d.plan||"Starting","Entitlement":d.until&&!remaining?"Expired":d.status||"Pending",
        "Time remaining":d.until?Math.ceil(remaining/86400)+" days":"Pending","Start":date(d.started),"Expiry":date(d.until),"Controller ID":d.id||"Pending"})}
      {d.plan==="Trial"&&<progress max={15*86400} value={Math.min(remaining,15*86400)} aria-label="Trial time remaining"/>}
      <p>Trial time starts at first successful registration. At expiry cloud discovery, remote connections and cloud update checks pause. Local administration and backups remain available.</p>
      <a href="https://zentryc.com/contact/" rel="noreferrer" target="_blank">Contact Zentryc about licensing ↗</a></>}
    <Err msg={problem||error}/>
  </section>;
}