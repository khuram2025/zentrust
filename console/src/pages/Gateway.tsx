import Interfaces from "./Interfaces";
import { useEffect, useState } from "react";
import { api, Device, Rule } from "../api";
import { Err, isPending } from "../ui";
import "./Gateway.css";

export type Port = { name:string; mac:string; address:string; mode?:"dhcp"|"static"; enabled?:boolean };
type Route = { interface:string; prefix:string; via:string };
export type Config = { ports:Port[]; routes:Route[] };
export type Link = { name:string; mac:string; addresses:string[]; up:boolean; enabled:boolean; mtu:number; role:string; mode:"dhcp"|"static"|"none"; primary:boolean; gateway:string };
export type Snapshot = {
  config:Config; revision:string; time:number; interfaces:Link[];
  table:(Route & {scope:string; source:string; metric:number})[];
  truncated:boolean; device?:string; standalone:boolean; state:string;
};
export type Maintenance = {state:string; message?:string; gateway?:Snapshot; managed?:{trial?:{until:number};static?:{dns:string}};directory?:{address:string}};
type Network = {id:string;name:string};
const endpoint="/v1/appliance/maintenance";
const params=new URLSearchParams(location.search);
const emptyRoute={interface:params.get("port")||"",prefix:"",via:""};
const routeUrl="/settings?tab=routing";
const nicUrl="/settings?tab=interfaces";
const deviceUrl="/devices?device=";
export default function Gateway({routes}:{routes:boolean}){
  const [data,set]=useState<Maintenance>();
  const [devices,setDevices]=useState<Device[]>([]);
  const [networks,setNetworks]=useState<Network[]>([]);
  const [rules,setRules]=useState<Rule[]>([]);
  const [error,fail]=useState("");
  const [note,notify]=useState("");
  const [busy,saving]=useState(false);
  const [route,draft]=useState<Route>(emptyRoute);
  const [adding,add]=useState(!!params.get("port"));
  const [selected,select]=useState(params.get("network")||"");
  const [tick,reload]=useState(0);
  const g=data?.gateway;
  const gateway=devices.find(d=>d.id===g?.device);
  const cfg=g?.config;
  const network=networks.find(n=>n.id===selected);
  const pending=data?.state==="busy";
  const stale=!g||Math.abs(Date.now()/1000-g.time)>45;
  const locked=busy||pending||!!error||stale||!g?.standalone||!g.interfaces.some(n=>n.primary);
  useEffect(()=>{
    let live=true;
    let timer:number;
    async function refresh(){
      try{
        const [m,d,n,r]=await Promise.all([api.get<Maintenance>(endpoint),api.get<Device[]>("/devices"),
          api.get<Network[]>("/networks"),api.get<Rule[]>("/rules")]);
        if(!live)return;
        set(m);setDevices(d);setNetworks(n);setRules(r);fail("");
        timer=window.setTimeout(refresh,m.state==="busy"?1200:6000);
      }catch{
        if(live){fail("Interface inventory unavailable. Check your owner session and the appliance connection.");timer=window.setTimeout(refresh,10000)}
      }
    }
    refresh();
    return ()=>{live=false;clearTimeout(timer)};
  },[tick]);
  function refresh(){reload(n=>n+1)}
  async function save(config:Config,summary:string){
    const comparable=(c:Config)=>JSON.stringify(c,["ports","routes","name","mac","address","mode","enabled","interface","prefix","via"]);
    if(g&&comparable(g.config)===comparable(config)){notify("No changes to save.");return true}
    if(!g||locked||!confirm(summary+"\n\nThe gateway will restart. Active routed connections may briefly pause. Management stays separate."))return;
    saving(true);fail("");notify("");
    try{
      await api.post(endpoint,{action:"configure-gateway",release:g.revision,routing:config});
      for(let i=0;i<42;i++){
        await new Promise(done=>setTimeout(done,1100));
        const m=await api.get<Maintenance>(endpoint);
        if(m.state==="failed"){notify(m.message||"Change rejected.");return}
        if(m.state==="ready"&&i>3&&m.gateway?.revision===g.revision){notify(m.message||"Settings unchanged.");return}
        if(m.state==="ready"&&m.gateway&&m.gateway.revision!==g.revision){
          set(m);add(false);draft(emptyRoute);notify(routes?(m.message||"Saved."):"Interface saved. Link status refreshes automatically.");return true;
        }
      }
      notify("Still waiting for the appliance. Refresh before making another change.");
    } catch{notify("Could not confirm this change. Refresh to check the saved configuration.")}
    finally{saving(false);refresh()}
  }
  async function approve(prefix:string,enabled:boolean){
    if(!gateway||locked||!confirm((enabled?"Approve ":"Withdraw ")+prefix+" on this gateway? Existing access policies may take effect immediately."))return;
    saving(true);
    try{
      const approved=gateway.approved_routes.filter(n=>n!==prefix);
      if(enabled)approved.push(prefix);
      const res=await api.put("/devices/"+gateway.id+"/routes",{approved});
      notify(isPending(res)?"Submitted for a second administrator’s approval.":"Route approval updated.");
    }catch{notify("The controller could not change route approval. Check pending changes and the gateway status.")}
    finally{saving(false);refresh()}
  }
  async function manage(action:string,profile?:object){
    if(busy||pending||action==="static-trial"&&locked)return false;
    saving(true);fail("");notify("");
    try{
      await api.post(endpoint,{action,profile});
      notify("Waiting for the management connection…");
      for(let i=0;i<32;i++){
        await new Promise(done=>setTimeout(done,1300));
        try{
          const m=await api.get<Maintenance>(endpoint);
          if(m.state==="busy")continue;
          set(m);notify(m.message||"Check management access.");
          return m.state==="ready";
        }catch{continue}
      }
      notify("Reconnect to check management access. Unconfirmed changes expire after 90 seconds.");
      return true;
    }catch{notify("Unable to apply settings. Check the address and your owner session.");return false}
    finally{saving(false);refresh()}
  }
  if(!routes)return <><Err msg={error}/>{g&&data?<Interfaces data={data} gateway={g} locked={locked}
    busy={busy||pending} message={stale?"Inventory is stale. Changes are paused until the next scan.":note} save={save} manage={manage} refresh={refresh}/>:<p>Waiting for interface inventory…</p>}</>;
  const usable=cfg?.ports.filter(p=>p.enabled!==false&&g?.interfaces.some(n=>n.name===p.name&&n.mac===p.mac&&n.enabled&&n.addresses.length))||[];
  return <section className="gw">
    <header><div><h2>{routes?"Routing table":"Appliance interfaces"}</h2>
      <p>{routes?"Publish a private subnet through a dedicated port. Select a client network and allow only the services it needs.":"New adapters appear automatically. Management and HA links are protected."}</p></div>
      <button type="button" className="ghost" onClick={refresh}>Refresh</button>
    </header>
    <Err msg={error}/>
    {!g&&data&&<p>Waiting for the appliance inventory. Check the interface service if this takes more than a minute.</p>}
    {g&&cfg&&<>
    <div className="gw-meta"><span className={"gw-dot "+(g.state==="Online"||g.state==="Ready"?"up":"")}/>Gateway <b>{g.state}</b>
      <span>{g.interfaces.length} interface{g.interfaces.length===1?"":"s"}</span><span>{cfg.routes.length} configured route{cfg.routes.length===1?"":"s"}</span>
      <span>Sampled {new Date(g.time*1000).toLocaleTimeString()}</span>
      <a href={routes?nicUrl:routeUrl}>{routes?"Manage interfaces":"Routing table"} →</a>
    </div>
    {stale&&<p role="alert">Inventory is stale. Changes are paused until the next sample.</p>}
    {!g.standalone&&<p>This appliance uses managed HA routing. <a href="/system">Open HA and transit settings</a></p>}
    {(busy||pending||note)&&<div className="gw-notice" role="status">{busy||pending?"Waiting for appliance…":note}</div>}
    <div className="gw-panel"><header><h3>Client routes</h3><button disabled={locked||!usable.length} onClick={()=>{draft({...emptyRoute,interface:usable[0].name});add(true)}}>Add route</button></header>
    {!usable.length?<p><a href={nicUrl}>Configure a dedicated interface</a> before adding routes.</p>:<>
    {adding&&<form onSubmit={e=>{e.preventDefault();save({...cfg,routes:[...cfg.routes,route]},"Advertise "+route.prefix+" on "+route.interface+"? Existing approvals and policies can become effective.")}}>
      <div className="gw-fields"><label>Interface<select required value={route.interface} onChange={e=>draft({...route,interface:e.target.value})}><option value="">Choose interface</option>
        {usable.map(p=><option key={p.name} value={p.name}>{p.name} · {p.address||g.interfaces.find(n=>n.name===p.name)?.addresses[0]}</option>)}</select></label>
      <label>Destination subnet<input required placeholder="172.20.8.0/24" value={route.prefix} onChange={e=>draft({...route,prefix:e.target.value.trim()})}/></label>
      <label>Next hop (optional)<input placeholder="Directly connected" value={route.via} onChange={e=>draft({...route,via:e.target.value.trim()})}/></label></div>
      <p>For a remote subnet, use a router on the selected port. Direct routes must be within its subnet. Routed traffic uses the gateway’s LAN address.</p>
      <footer><button disabled={locked}>Save route</button><button className="ghost" type="button" onClick={()=>add(false)}>Cancel</button></footer>
    </form>}
    <label>Client network<select value={selected} onChange={e=>select(e.target.value)}><option value="">Choose a network</option>{networks.map(n=><option key={n.id} value={n.id}>{n.name}</option>)}</select></label>
    <p>Approve a route, then attach it by saving a service policy for the selected network. Manage or detach existing grants in <a href="/access-rules">Access rules</a>.</p>
    </>}
    {cfg.routes.map(r=>{
      const paused=cfg.ports.some(p=>p.name===r.interface&&p.enabled===false);
      const live=!paused&&gateway?.online&&gateway.advertised_routes.includes(r.prefix)&&g.state==="Online"&&g.interfaces.some(p=>p.name===r.interface&&p.up&&p.enabled&&p.addresses.length);
      const approved=gateway?.approved_routes.includes(r.prefix);
      const grants=rules.filter(q=>q.action==="allow"&&q.dst.includes("net:"+r.prefix));
      return <article className="gw-row" key={r.prefix}>
        <div><strong>{r.prefix}</strong><p>{r.interface} · {r.via?"Via "+r.via:"Directly connected"}</p></div>
        <div><b>{paused?"Paused · port disabled":!live?"Waiting for gateway":approved?"Approved":"Pending approval"}</b>
        <p>{grants.map(q=><a key={q.id} href={"/access-rules?edit="+q.id}>{q.name} · {q.status} </a>)}{!grants.length&&"No exact grants"}</p></div>
        <footer>
          <button className="ghost" disabled={locked||(!live&&!approved)} onClick={()=>approve(r.prefix,!approved)}>{approved?"Withdraw":"Approve route"}</button>
          {network&&approved&&live&&<a href={"/access-rules?network="+network.id+"&route="+encodeURIComponent(r.prefix)}>Attach to {network.name} →</a>}
          <button className="ghost" disabled={locked||!!approved||!!grants.length} onClick={()=>save({...cfg,routes:cfg.routes.filter(x=>x.prefix!==r.prefix)},"Remove "+r.prefix+"?")}>Remove route</button>
        </footer></article>
    })}
    {!!cfg.routes.length&&<p>To remove a route, delete its exact policies and withdraw approval first. Broader grants can also affect reachability. <a href="/firewall">Check effective access →</a></p>}
    {gateway&&<a href={deviceUrl+gateway.id+"&tab=settings"}>Gateway device settings →</a>}
    </div>
    <h3>Installed IPv4 routes</h3>
    <div className="gw-scroll"><table><thead><tr>{["Destination","Next hop","Interface","Table","Source","Metric"].map(h=><th key={h}>{h}</th>)}</tr></thead>
    <tbody>{g.table.map((r,i)=><tr key={i}><td>{r.prefix}</td><td>{r.via||"On link"}</td><td>{r.interface}</td><td>{r.scope}</td><td>{r.source}</td><td>{r.metric}</td></tr>)}</tbody></table></div>
    {g.truncated&&<p>Showing the first 128 installed routes.</p>}
    </>}
  </section>
}
