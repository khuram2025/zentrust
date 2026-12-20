import Interfaces from "./Interfaces";
import { useEffect, useState } from "react";
import { api, Device, Rule } from "../api";
import { Err, isPending } from "../ui";
import "./Gateway.css";

export type Port = { name:string; mac:string; address:string; mode?:"dhcp"|"static"; enabled?:boolean };
type Route = { interface:string; prefix:string; via:string; network?:string };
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
    const comparable=(c:Config)=>JSON.stringify(c,["ports","routes","name","mac","address","mode","enabled","interface","prefix","via","network"]);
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
  const candidates=g?.interfaces.filter(n=>!n.primary&&n.enabled&&n.up&&n.addresses.length&&(
    (n.role==="Gateway"&&cfg?.ports.some(p=>p.name===n.name&&p.mac===n.mac&&p.enabled!==false))||
    (n.role==="Available"&&n.mode==="dhcp"&&!cfg?.ports.some(p=>p.name===n.name))
  ))||[];
  const port=candidates.find(n=>n.name===route.interface);
  const adopt=port?.role==="Available";
  const scopeMissing=!!selected&&!network;
  const scope=network?.name||(selected?"Unknown network":"All networks");
  const visible=cfg?.routes.filter(r=>!selected||!r.network||r.network===selected)||[];
  const reason=!g?"Waiting for inventory.":!g.standalone?"HA transit routes are managed under Appliance.":
    !g.interfaces.some(n=>n.primary)?"Management interface not detected. Check the appliance console.":
    stale?"Inventory is stale. Waiting for the next scan.":scopeMissing?"Select an existing network.":
    data?.managed?.trial?"Finish the management address test in Interfaces first.":
    !candidates.length?"No eligible gateway port. Enable a spare Ethernet interface, connect it and assign a private IPv4 address. The primary management port is protected.":"";
  function choose(id:string){
    select(id);add(false);draft(emptyRoute);notify("");
    window.history.replaceState(null,"",routeUrl+(id?"&network="+encodeURIComponent(id):""));
  }
  function publish(){
    if(!cfg||!port||reason||locked)return;
    const next=selected?{...route,network:selected}:route;
    const ports=adopt?[...cfg.ports,{name:port.name,mac:port.mac,enabled:true,mode:"dhcp" as const,address:""}]:cfg.ports;
    const move=adopt?"Move "+port.name+" into the isolated gateway and request a new DHCP lease? Its current system address and routes will be replaced.\n\n":"";
    save({ports,routes:[...cfg.routes,next]},move+"Publish "+route.prefix+" through "+port.name+" for "+(selected?scope+" only":"all current and future networks")+"? Route approval and access policies still apply.");
  }
  return <section className="gw">
    <header><div><h2>Routing table</h2>
      <p>Choose where a private subnet is available. Access rules control which services clients can use.</p></div>
      <button type="button" className="ghost" onClick={refresh}>Refresh</button>
    </header>
    <Err msg={error}/>
    {!g&&<p>Waiting for appliance inventory…</p>}
    {g&&cfg&&<>
    <div className="gw-meta"><span className={"gw-dot "+(g.state==="Online"||g.state==="Ready"?"up":"")}/>Gateway <b>{g.state}</b>
      <span>{g.interfaces.length} interfaces</span><span>{cfg.routes.length} configured routes</span>
      <span>Last scan {new Date(g.time*1000).toLocaleTimeString()}</span>
      <a href={nicUrl}>Manage interfaces →</a>
    </div>
    <div className="gw-panel">
      <header><div><h3>Client routes</h3><p>{selected?"Network view includes inherited appliance routes.":"Appliance view shows all routes and their scope."}</p></div>
        <button disabled={locked||!!reason||adding} onClick={()=>{draft({...emptyRoute,interface:candidates[0].name});notify("");add(true)}}>Add route</button></header>
      <div className="gw-scope">
        <div className="gw-tabs" role="group" aria-label="Routing scope">
          <button className="ghost" aria-pressed={!selected} disabled={busy||adding} onClick={()=>choose("")}>Appliance</button>
          <button className="ghost" aria-pressed={!!selected} disabled={busy||adding||!networks.length} onClick={()=>choose(selected||networks[0].id)}>Network</button>
        </div>
        {selected?<label>Client network<select disabled={busy||adding} value={selected} onChange={e=>choose(e.target.value)}>
          {scopeMissing&&<option value={selected}>Network unavailable</option>}
          {networks.map(n=><option value={n.id} key={n.id}>{n.name} · {n.id}</option>)}</select></label>
          :<p>New routes apply to all current and future networks.</p>}
      </div>
      {reason&&<div className="gw-notice" role="alert">{reason} <a href={g.standalone?nicUrl:"/system"}>{g.standalone?"Open interfaces":"Open appliance"}</a></div>}
      {!reason&&g.state==="Off"&&!adding&&<p>Adding the first route starts the gateway. You can assign a spare DHCP interface here.</p>}
      {(busy||pending||note)&&<div className="gw-notice" role="status">{busy||pending?"Applying changes…":note}</div>}
      {adding&&<form onSubmit={e=>{e.preventDefault();publish()}}>
        <header><strong>New route</strong><span className={"gw-badge"+(selected?" private":"")}>{selected?scope+" only":"Appliance · All networks"}</span></header>
        <div className="gw-fields"><label>Interface<select required value={route.interface} onChange={e=>draft({...route,interface:e.target.value})}><option value="">Choose interface</option>
          {candidates.map(n=><option key={n.mac} value={n.name}>{n.name} · {n.addresses[0]}{n.role==="Available"?" · Assign to gateway":""}</option>)}</select></label>
          <label>Destination subnet<input required placeholder="172.20.8.0/24" value={route.prefix} onChange={e=>draft({...route,prefix:e.target.value.trim()})}/></label>
          <label>Next hop (optional)<input placeholder="Directly connected" value={route.via} onChange={e=>draft({...route,via:e.target.value.trim()})}/></label></div>
        {adopt&&<div className="gw-assignment"><strong>Assign {port.name} to the gateway</strong><p>Saving moves this port out of the system table and renews its DHCP lease. Management remains on the primary port. For a fixed address, <a href={nicUrl}>configure the interface first</a>.</p></div>}
        <p>Leave next hop empty for a directly connected subnet. For a remote subnet, enter the on-link router’s IP. Each destination must be unique across the appliance.</p>
        <footer><button disabled={locked||!port||!!reason}>Save route</button><button className="ghost" type="button" disabled={busy} onClick={()=>add(false)}>Cancel</button></footer>
      </form>}
      {!visible.length&&!adding&&<div className="gw-none">No client routes {selected?"for "+scope:"configured"}</div>}
      {visible.map(r=>{
        const paused=cfg.ports.some(p=>p.name===r.interface&&p.enabled===false);
        const live=!paused&&gateway?.online&&gateway.advertised_routes.includes(r.prefix)&&g.state==="Online"&&g.interfaces.some(p=>p.name===r.interface&&p.up&&p.enabled&&p.addresses.length);
        const approved=gateway?.approved_routes.includes(r.prefix);
        const grants=rules.filter(q=>q.action==="allow"&&q.dst.includes("net:"+r.prefix));
        const owner=networks.find(n=>n.id===r.network);
        const inherited=!!selected&&!r.network;
        const target=r.network||selected;
        return <article className="gw-row" key={r.prefix}>
          <div><strong>{r.prefix}</strong><p>{r.interface} · {r.via?"Via "+r.via:"Directly connected"}</p></div>
          <span className={"gw-badge"+(r.network?" private":"")}>{r.network?(owner?.name||"Missing network")+" only":inherited?"Inherited · Appliance":"All networks"}</span>
          <div><b>{paused?"Paused · port disabled":!live?"Waiting for gateway":approved?"Approved":"Pending approval"}</b>
          <p>{grants.map(q=><a key={q.id} href={"/access-rules?edit="+q.id}>{q.name} · {q.status} </a>)}{!grants.length&&"No exact grants"}</p></div>
          <footer>
            {inherited?<a href={routeUrl}>Manage globally →</a>:<>
              <button className="ghost" disabled={locked||(!approved&&(!live||!!r.network&&!owner))} onClick={()=>approve(r.prefix,!approved)}>{approved?"Withdraw":"Approve route"}</button>
              <button className="ghost" disabled={locked||!!approved||!!grants.length} onClick={()=>save({...cfg,routes:cfg.routes.filter(x=>x.prefix!==r.prefix)},"Remove "+r.prefix+" from "+(r.network?owner?.name||r.network:"all networks")+"?")}>Remove route</button>
            </>}
            {approved&&live&&(!r.network||owner)&&!scopeMissing&&<a href={"/access-rules?route="+encodeURIComponent(r.prefix)+(target?"&network="+target:"")}>Create access rule →</a>}
          </footer></article>
      })}
      {!!visible.length&&<p>Approve the route, then review <a href="/access-rules">access rules</a>. Broader grants can also apply within the route scope. To remove a route, delete its exact policies and withdraw approval. <a href="/firewall">Check effective access →</a></p>}
      {gateway&&<a href={deviceUrl+gateway.id+"&tab=settings"}>Gateway device settings →</a>}
    </div>
    <h3>Installed IPv4 routes</h3>
    <p>Read-only appliance table. Client routes above determine which destinations can be published.</p>
    <div className="gw-scroll"><table><thead><tr>{["Destination","Next hop","Interface","Table","Source","Metric"].map(h=><th key={h}>{h}</th>)}</tr></thead>
    <tbody>{g.table.map((r,i)=><tr key={i}><td>{r.prefix}</td><td>{r.via||"On link"}</td><td>{r.interface}</td><td>{r.scope}</td><td>{r.source}</td><td>{r.metric}</td></tr>)}</tbody></table></div>
    {g.truncated&&<p>Showing the first 128 installed routes.</p>}
    </>}
  </section>
}
