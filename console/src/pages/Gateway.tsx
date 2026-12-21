import Interfaces from "./Interfaces";
import { useEffect, useState } from "react";
import RouteEditor, {connected, type Edit} from "./ClientRouteEditor";
import { api, ApiError, Device, Rule } from "../api";
import { confirmAction, Err, isPending } from "../ui";
import { navigate, useLocation } from "../nav";
import "./Gateway.css";

export type Port = { name:string; mac:string; address:string; mode?:"dhcp"|"static"; enabled?:boolean };
export type Route = { interface:string; prefix:string; via:string; network?:string; mode?:"nat"|"routed" };
export type Config = { ports:Port[]; routes:Route[]; drafts?:Route[] };
export type Link = { name:string; mac:string; addresses:string[]; up:boolean; enabled:boolean; mtu:number; role:string; mode:"dhcp"|"static"|"none"; primary:boolean; gateway:string };
export type Snapshot = {
  overlay?:string; config:Config; revision:string; time:number; interfaces:Link[];
  table:(Route & {scope:string; source:string; metric:number})[];
  truncated:boolean; device?:string; standalone:boolean; state:string;
};
export type Maintenance = {state:string; message?:string; gateway?:Snapshot; managed?:{trial?:{until:number};static?:{dns:string}};directory?:{address:string}};
export type Network = {id:string;name:string;pool?:string};
const endpoint="/v1/appliance/maintenance";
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
  const [editing,edit]=useState<Edit>();
  // the network scope and a requested port come from the address, so links and Back work without a reload
  const {params}=useLocation();
  const selected=params.get("network")||"";
  const port=params.get("port");
  const [requested,request]=useState(port);
  useEffect(()=>request(port),[port]);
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
  async function save(config:Config,summary:string,draftOnly=false){
    const comparable=(c:Config)=>JSON.stringify(c,["ports","routes","drafts","name","mac","address","mode","enabled","interface","prefix","via","network"]);
    if(g&&comparable(g.config)===comparable(config)){notify("No changes to save.");return}
    if(!g||locked||(!draftOnly&&!await confirmAction({title:summary,body:"The gateway will restart. Active routed connections may briefly pause. Management stays separate.",action:"Apply"})))return;
    saving(true);fail("");notify("");
    try{
      await api.post(endpoint,{action:"configure-gateway",release:g.revision,routing:config});
      for(let i=0;i<42;i++){
        await new Promise(done=>setTimeout(done,1100));
        const m=await api.get<Maintenance>(endpoint);
        if(m.state==="failed"){notify(m.message||"Change rejected.");return}
        if(m.state==="ready"&&i>3&&m.gateway?.revision===g.revision){notify(m.message||"Settings unchanged.");return}
        if(m.state==="ready"&&m.gateway&&m.gateway.revision!==g.revision){
          set(m);notify(routes?(m.message||"Saved."):"Interface saved. Link status refreshes automatically.");return true;
        }
      }
      notify("Still waiting for the appliance. Refresh before making another change.");
    } catch(e){notify(e instanceof ApiError?e.message:"Could not confirm this change. Refresh to check the saved configuration.")}
    finally{saving(false);refresh()}
  }
  async function approve(prefix:string,enabled:boolean){
    if(!gateway||locked||!await confirmAction({title:(enabled?"Approve ":"Withdraw ")+prefix+" on this gateway?",
      body:"Existing firewall rules may take effect immediately.",action:enabled?"Approve route":"Withdraw route",danger:!enabled}))return;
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

  const scopeMissing=!!selected&&!network;
  const scope=network?.name||(selected?"Unknown network":"All networks");
  const visible=cfg?.routes.filter(r=>!selected||!r.network||r.network===selected)||[];
  const reason=!g?"Waiting for inventory.":!g.standalone?"HA transit routes are managed under Appliance.":
    !g.interfaces.some(n=>n.primary)?"Management interface not detected. Check the appliance console.":
    stale?"Inventory is stale. Waiting for the next scan.":scopeMissing?"Select an existing network.":
    data?.managed?.trial?"Finish the management address test in Interfaces first.":
    !candidates.length?"No eligible gateway port. Enable a spare Ethernet interface, connect it and assign a private IPv4 address. The primary management port is protected.":"";
  function choose(id:string){
    edit(undefined);request(null);notify("");
    navigate(routeUrl+(id?"&network="+encodeURIComponent(id):""),true);
  }
  function open(mode:Edit["mode"],original?:Route,nic=candidates[0],draftIndex?:number){
    if(!g)return;
    const initial=original||{interface:nic.name,prefix:connected(nic),via:"",mode:"routed" as const,network:selected||undefined};
    edit({mode,original,initial,revision:g.revision,draftIndex});notify("");request(null);
  }
  const preferred=candidates.find(n=>n.name===requested);
  const editor=editing||(preferred&&g&&!reason?{mode:"create" as const,revision:g.revision,initial:{
    interface:preferred.name,prefix:connected(preferred),via:"",mode:"routed" as const,network:selected||undefined
  }}:undefined);
  function close(){edit(undefined);request(null);notify("")}
  async function submit(config:Config,summary:string,id?:string,draftOnly=false){
    if(await save(config,summary,draftOnly)){
      if(id!==undefined&&id!==(selected||""))choose(id);
      request(null);edit(undefined);
      notify(draftOnly?(editor?.mode==="delete"?"Draft deleted.":"Draft saved. No live routes changed."):editor?.mode==="delete"?"Route deleted. Firewall rules were kept.":"Route saved. Review approval and firewall rules.");
    }
  }
  return <section className="gw">
    <header><div><h2>Routing table</h2>
      <p>Save a draft to test a route without affecting traffic. Publish when the destination and next hop are ready.</p></div>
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
        <button disabled={locked||!!reason||!!editor} onClick={()=>open("create")}>Add route</button></header>
      <div className="gw-scope">
        <div className="gw-tabs" role="group" aria-label="Routing scope">
          <button className="ghost" aria-pressed={!selected} disabled={busy||!!editor} onClick={()=>choose("")}>Appliance</button>
          <button className="ghost" aria-pressed={!!selected} disabled={busy||!!editor||!networks.length} onClick={()=>choose(selected||networks[0].id)}>Network</button>
        </div>
        {selected?<label>Client network<select disabled={busy||!!editor} value={selected} onChange={e=>choose(e.target.value)}>
          {scopeMissing&&<option value={selected}>Network unavailable</option>}
          {networks.map(n=><option value={n.id} key={n.id}>{n.name} · {n.id}</option>)}</select></label>
          :<p>New routes apply to all current and future networks.</p>}
      </div>
      {reason&&<div className="gw-notice" role="alert">{reason} <a href={g.standalone?nicUrl:"/system"}>{g.standalone?"Open interfaces":"Open appliance"}</a></div>}
      {!reason&&g.state==="Off"&&!editor&&<p>Adding the first route starts the gateway. You can assign a spare DHCP interface here.</p>}
      {(busy||pending||note)&&<div className="gw-notice" role="status">{busy||pending?"Applying changes…":note}</div>}
      {editor&&<RouteEditor edit={editor} g={g} ports={candidates} networks={networks} locked={locked||!!data?.managed?.trial}
        busy={busy||pending} approved={gateway?.approved_routes||[]} message={error||note} close={close}
        withdraw={prefix=>approve(prefix,false)} submit={submit}/>}
      {cfg.drafts?.map((d,i)=>selected&&d.network!==selected?null:
        <article className="gw-row gw-draft" key={"draft:"+i}>
          <div><strong>{d.prefix}</strong><p>{d.mode==="nat"?"NAT":"Routed"} · {d.interface} · {d.via?"Via "+d.via:"No next hop set"}</p></div>
          <span className="gw-badge">{d.network?(networks.find(n=>n.id===d.network)?.name||"Missing network")+" only":"All networks"}</span>
          <b>Draft · Not published</b>
          <footer><button className="ghost" disabled={locked} onClick={()=>open("edit",d,undefined,i)}>Edit draft</button>
            <button className="ghost gw-delete" disabled={locked} onClick={()=>open("delete",d,undefined,i)}>Delete draft</button></footer>
        </article>)}
      {!visible.length&&!editor&&!cfg.drafts?.some(d=>!selected||d.network===selected)&&<div className="gw-none">No saved routes {selected?"for "+scope:"yet"}. {candidates.length>0&&"Add a connected subnet or route through a router."}</div>}
      {visible.map(r=>{
        const paused=cfg.ports.some(p=>p.name===r.interface&&p.enabled===false);
        const live=!paused&&gateway?.online&&gateway.advertised_routes.includes(r.prefix)&&g.state==="Online"&&g.interfaces.some(p=>p.name===r.interface&&p.up&&p.enabled&&p.addresses.length);
        const approved=gateway?.approved_routes.includes(r.prefix);
        const grants=rules.filter(q=>q.action==="allow"&&q.dst.includes("net:"+r.prefix));
        const owner=networks.find(n=>n.id===r.network);
        const inherited=!!selected&&!r.network;
        const target=r.network||selected;
        return <article className="gw-row" key={r.prefix}>
          <div><strong>{r.prefix}</strong><p>{r.mode==="routed"?"Routed":"NAT"} · {r.interface} · {r.via?"Via "+r.via:"Directly connected"}</p></div>
          <span className={"gw-badge"+(r.network?" private":"")}>{r.network?(owner?.name||"Missing network")+" only":inherited?"Inherited · Appliance":"All networks"}</span>
          <div><b>{paused?"Paused · port disabled":!live?"Waiting for gateway":approved?"Approved":"Pending approval"}</b>
          <p>{grants.map(q=><a key={q.id} href={"/firewall-rules?edit="+q.id}>{q.name} · {q.status} </a>)}{!grants.length&&"No exact grants"}</p></div>
          <footer>
            {inherited?<a href={routeUrl}>Manage globally →</a>:<>
              <button className="ghost" disabled={locked||(!approved&&(!live||!!r.network&&!owner))} onClick={()=>approve(r.prefix,!approved)}>{approved?"Withdraw":"Approve route"}</button>
              <button className="ghost" disabled={locked} onClick={()=>open("edit",r)}>Edit</button>
              <button className="ghost gw-delete" disabled={locked} onClick={()=>open("delete",r)}>Delete</button>
            </>}
            {approved&&live&&(!r.network||owner)&&!scopeMissing&&<a href={"/firewall-rules?route="+encodeURIComponent(r.prefix)+(target?"&network="+target:"")}>Create firewall rule →</a>}
          </footer></article>
      })}
      {!!visible.length&&<p>Approve the route, then review <a href="/firewall-rules">firewall rules</a>. Broader grants can also apply within the route scope. Withdraw approval before editing or deleting an active route. Firewall rules are managed separately. <a href="/firewall-rules?tab=reach">Check effective access →</a></p>}
      {gateway&&<a href={deviceUrl+gateway.id+"&tab=settings"}>Gateway device settings →</a>}
    </div>
    <h3>Appliance IPv4 table</h3>
    <p>System and DHCP entries follow interface settings. Publish a connected gateway subnet to manage it under Client routes.</p>
    <div className="gw-scroll"><table><thead><tr>{["Destination","Next hop","Interface","Table","Source","Metric","Action"].map(h=><th key={h}>{h}</th>)}</tr></thead>
    <tbody>{g.table.map((r,i)=>{
      const nic=candidates.find(n=>n.name===r.interface&&connected(n)===r.prefix);
      const saved=cfg.routes.find(n=>n.interface===r.interface&&n.prefix===r.prefix);
      return <tr key={i}><td>{r.prefix}</td><td>{r.via||"On link"}</td><td>{r.interface}</td><td>{r.scope}</td><td>{r.source}</td><td>{r.metric}</td><td>
        {saved?(selected&&saved.network!==selected?<a href={routeUrl}>Manage at appliance</a>:
          <button className="ghost" disabled={locked} onClick={()=>open("edit",saved)}>Edit route</button>):
          nic?<button className="ghost" disabled={locked||!!reason} onClick={()=>open("create",undefined,nic)}>Publish subnet</button>:
          <a href={nicUrl}>Interface settings</a>}
      </td></tr>
    })}</tbody></table></div>
    {g.truncated&&<p>Showing the first 128 installed routes.</p>}
    </>}
  </section>
}
