import { useEffect, useState } from "react";
import { api, type Connectivity } from "../api";
import { useLoad, Err, confirmAction, Page, useSection } from "../ui";
import { DeviceConnections, DirectAccessCard, useConnectivity, type Reading } from "./Connectivity";
import { countedOn, namedBy, tunnelsOf, type GatewayRow } from "./controlPath";
import Maintenance from "./Maintenance";

const endpoint="/v1/appliance/maintenance";
type Directory = {
  cloud?: boolean; paused?: boolean; connected: boolean; address: string;
  id?: string; seen?: number; plan?: string; status?: string; started?: number;
  until?: number; version?: string; networks?: string[]; requested?: number;
  ready?: number; clients?: number; traffic?: number;
  gateways?: GatewayRow[];
  busy?: number; available?: number; limit?: number; capacity_rejections?: number;
};
type Snapshot = {
  state: string; ha?: boolean; message?: string; directory?: Directory;
  managed?: {enrolled?:boolean; tunnel?:boolean; lease?:number};
};
const date=(seconds?:number)=>seconds?new Date(seconds*1000).toLocaleString():"Waiting for registration";
/** System, Cloud and license: how devices reach the controller, for every role; its registration and gateways, for owners. */
export function CloudTab({owner}:{owner:boolean}){
  const from=useConnectivity();
  useSection(from.view);
  return <Page title="Cloud and license">
    <DeviceConnections from={from}/>
    <DirectAccessCard from={from} canEdit={owner}/>
    {owner?<CloudSettings tab="cloud" from={from}/>:<>{from.view===null&&<p className="muted">This controller does not say how devices reach it.</p>}
      <p className="muted">Owners also see the registration, the gateways and the license here.</p></>}
  </Page>;
}
export default function CloudSettings({tab,from}:{tab:string;from?:Reading}){
  const {data,error,reload}=useLoad(()=>api.get<Snapshot>(endpoint));
  const [busy,setBusy]=useState(false);
  const [problem,setProblem]=useState("");
  useEffect(()=>{const t=setInterval(reload,data?.state==="busy"?1800:12000);return ()=>clearInterval(t)},[reload,data?.state]);
  useSection(data);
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
  const t=tunnelsOf(d??{});
  const reach=from?.view;
  // a controller that does not count its devices leaves the count of one gateway, which is no total
  const counted=countedOn(d??{});
  function named(from:Connectivity,host:string){
    const n=namedBy(from,host);
    return n.count==null?"Not reported":n.count+(n.silent?" · "+n.silent+" more did not say":"");
  }
  function rows(fields:Record<string,string|number>){
    return <dl className="pairs">{Object.entries(fields).map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>;
  }
  if(tab==="updates")return <Maintenance refresh={reload}/>;
  if(!data)return <Err msg={error||"Loading appliance status…"}/>;
  const locked=busy||data.state==="busy";
  const part=(tab:string)=><section key={tab} id={tab==="controller"?undefined:tab} className="card stack narrow">
    <header><h2>{tab==="license"?"License details":tab==="cloud"?"Cloud connectivity":"Controller"}</h2>
      <span className={"badge "+(live?"approved":"")}>{state}</span></header>
    {!d?.cloud&&tab!=="controller"&&<p>This controller uses {data.ha?"high availability":"local or managed provisioning"}. Its registration is on the <a href="/system">Appliance page</a>.</p>}
    {tab==="controller"&&<>
      {rows({"Management address":d?.address||location.hostname,"Deployment":data.ha?"High availability":"Standalone",...(d?.cloud?{"Controller ID":d.id||"Pending","Last check-in":date(d.seen)}:{})})}
      {d?.cloud&&<a href="/system?tab=cloud">Cloud connectivity</a>}</>}
    {tab==="cloud"&&d?.cloud&&<>
      {rows({"Service":"zentryc.com · outbound TCP 443","Client tunnel":active&&d.ready?"Connected · WSS":d.paused?"Paused":"Waiting for lease",
        "Open tunnels, all gateways":live?t.open:0,
        ...(live && t.waiting!=null?{["Warm, waiting for a device"+(t.of&&" · "+t.of)]:t.waiting,["In use"+(t.of&&" · "+t.of)]:t.busy||0,
          ["Capacity limits reached"+(t.of&&" · "+t.of)]:t.rejected||0}:{}),
        ...(reach===null?{["Clients on "+(counted??"one gateway")+" only"]:live?d.clients||0:0}:{}),"Device API transfer":((d.traffic||0)/1048576).toFixed(2)+" MiB",
        "Last heartbeat":date(d.seen),"Published networks":(d.networks?.length||0)+" / "+(d.requested||0)})}
      {d.gateways?.length ? <section aria-label="Gateway health" className="stack">
        <h3>Gateway health</h3>
        {d.gateways.map(g=><div className="card stack" key={g.host}>
          <header><strong>{g.host}</strong>
            <span className={"badge "+(live&&g.online&&g.ready?"approved":"")}>
              {d.paused?"Paused":!live?"Stale":!g.online?"Offline":g.ready?"Connected":"Waiting for tunnel"}
            </span></header>
          {rows({"Role":g.primary?"Primary":"Regional","Heartbeat latency":live&&g.latency_ms!=null?g.latency_ms+" ms":"—",
            "Warm tunnels":!live?0:g.available!=null?g.available+" waiting · "+(g.busy||0)+" in use":g.ready,
            "Clients at its last check-in":live?g.clients:0,...(reach?{"Devices reporting it now":named(reach,g.host)}:{})})}
        </div>)}
        <p>The appliance opens warm tunnels in advance, so that a device connects at once. They are not devices. No devices on a gateway is normal while they use another one or connect directly.</p>
        <p>Each gateway checks in and counts on its own. A device can use more than one, so these counts cannot be added together.{reach&&" The total is under Device connections."}</p>
      </section>:null}
      <p>{d.networks?.map(id=><code key={id}>{id} </code>)}</p>
      {live && (d.networks?.length||0)<(d.requested||0)&&<p role="alert">Some IDs are unavailable. Check the license and verify ownership before sharing an ID.</p>}
      {live&&t.waiting!=null&&<>
        <p>Each client can use several streams. The appliance maintains a reserve and adds tunnels as needed, up to {t.limit} streams on each gateway. Counts reflect the last heartbeat. Rejections are counted since the gateway started.</p>
        {!!t.dry.length&&<p role="alert">No spare tunnels on {t.dry.join(" and ")} at the last heartbeat. Check the connection again to see if the reserve has recovered.</p>}
      </>}
      <p>Discovery carries the encrypted device API. The management console stays private. Peer traffic follows the firewall rules.</p>
      <div className="row"><button disabled={locked} onClick={()=>command("refresh-registration")}>{d.paused?"Reconnect":"Check connection"}</button>
      {!d.paused&&<button className="ghost" disabled={locked} onClick={()=>command("disconnect-controller")}>Disconnect</button>}</div>
      <p role="status">{locked?"Checking registration…":data.message}</p>
      {(!live&&!d.paused)&&<p>Confirm DNS, clock and HTTPS access. The appliance retries every 30 seconds.</p>}
    </>}
    {tab==="license"&&d?.cloud&&<>
      {rows({"Plan":d.plan==="Trial"?"Full trial · 15 days":d.plan||"Starting","Entitlement":d.until&&!remaining?"Expired":d.status||"Pending",
        "Time remaining":d.until?Math.ceil(remaining/86400)+" days":"Pending","Start":date(d.started),"Expiry":date(d.until),"Controller ID":d.id||"Pending"})}
      {d.plan==="Trial"&&<progress max={15*86400} value={Math.min(remaining,15*86400)} aria-label="Trial time remaining"/>}
      <p>Trial time starts at first successful registration. At expiry cloud discovery, remote connections and cloud update checks pause. Local administration and backups remain available.</p>
      <a href="https://zentryc.com/contact/" rel="noreferrer" target="_blank">Contact Zentryc about licensing ↗</a></>}
    {tab!=="license"&&<Err msg={problem||error}/>}
  </section>;
  // the license is part of the connection to Zentryc; without one there is only the note above
  return <>{part(tab)}{tab==="cloud"&&d?.cloud&&part("license")}</>;
}