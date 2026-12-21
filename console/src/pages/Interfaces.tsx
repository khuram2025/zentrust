import { useEffect, useRef, useState } from "react";
import type { Config, Link, Maintenance, Port, Snapshot } from "./Gateway";
import { confirmAction } from "../ui";
import "./Interfaces.css";

type Props = {
  data: Maintenance;
  gateway: Snapshot;
  locked: boolean;
  busy: boolean;
  message: string;
  save: (cfg: Config, summary: string) => Promise<boolean | undefined>;
  manage: (action: string, profile?: object) => Promise<boolean>;
  refresh: () => void;
};

function SymbolIcon({kind}:{kind:"port"|"lock"|"refresh"|"edit"|"search"|"close"}) {
  const d={
    port:"M3 5h18v12h-5v3H8v-3H3z M7 5v5m3-5v5m4-5v5m3-5v5",
    lock:"M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3m-4 4v3",
    refresh:"M20 4v6h-6 M20 10a8 8 0 1 0-.5 6",
    edit:"m4 16 12-12 4 4-12 12H4z M14 6l4 4",
    search:"M16 16l5 5 M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0",
    close:"M5 5l14 14M19 5 5 19"
  }[kind];
  return <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d}/></svg>;
}

function label(n:Link){
  return !n.enabled?"Disabled":!n.up?"No link":!n.addresses.length?(n.mode==="dhcp"?"Waiting for lease":"No IPv4"):"Link up";
}
function selectable(n:Link){
  return !n.primary && ["Available","Gateway"].includes(n.role);
}
function stateBadge(n:Link){
  const kind=!n.enabled?"off":!n.up||!n.addresses.length?"wait":"up";
  return <span className={"if-state "+kind}><i/>{label(n)}</span>;
}

type Editor={nic:Link;port?:Port;rev:string};

export default function Interfaces({data,gateway:g,locked,busy,message,save,manage,refresh}:Props){
  const [query,search]=useState("");
  const [filter,choose]=useState("All");
  const [editor,open]=useState<Editor>();
  const [now,clock]=useState(Date.now()/1000);
  const cfg=g.config;
  const trial=data.managed?.trial;
  const trialLeft=Math.max(0,Math.ceil((trial?.until||0)-Math.max(now,Date.now()/1000)));
  useEffect(()=>{
    if(!trial)return;
    clock(Date.now()/1000);
    const t=setInterval(()=>clock(Date.now()/1000),1000);
    return ()=>clearInterval(t);
  },[trial?.until]);
  const list=g.interfaces.filter(n=>
    [n.name,n.mac,n.role,n.mode,...n.addresses].join(" ").toLowerCase().includes(query.trim().toLowerCase())&&
    (filter==="All"||(filter==="Enabled"?n.enabled:!n.enabled)));
  const find=(n:Link)=>cfg.ports.find(p=>p.name===n.name&&p.mac===n.mac);
  const blocked=locked||!!trialLeft;
  function withPort(port:Port){
    return {...cfg,ports:[...cfg.ports.filter(p=>p.name!==port.name),port]};
  }
  function toggle(n:Link){
    if(!selectable(n)||blocked)return;
    const port=find(n)||{name:n.name,mac:n.mac,mode:"dhcp" as const,address:""};
    const count=cfg.routes.filter(r=>r.interface===n.name).length;
    const action=n.enabled?"Disable":"Enable";
    const info=count?" This will "+(n.enabled?"pause":"resume")+" "+count+" configured route"+(count===1?"":"s")+".":"";
    save(withPort({...port,enabled:!n.enabled}),action+" "+n.name+"?"+info+(!find(n)?" This assigns the port to the isolated gateway.":""));
  }
  return <section className="interfaces">
    <header className="if-title"><div><h2>Interfaces</h2><p>Manage appliance ports and IPv4 addressing.</p></div>
      <div><a href="/settings?tab=routing">Routing table →</a><button className="ghost" onClick={refresh}><SymbolIcon kind="refresh"/>Refresh</button></div>
    </header>
    {trialLeft>0&&<div className="if-alert" role="status"><strong>Check management access · {trialLeft}s remaining</strong>
      <p>Verify access and DNS before keeping this configuration. The previous settings return automatically on timeout.</p>
      <button disabled={busy} onClick={()=>manage("static-confirm")}>Keep settings</button>{" "}
      <button disabled={busy} className="ghost" onClick={()=>manage("static-cancel")}>Revert now</button></div>}
    {(busy||message)&&<div className="if-info" role="status">{busy?"Applying appliance settings…":message}</div>}
    {!g.standalone&&<p>HA and transit ports are managed under <a href="/system">Appliance</a>.</p>}
    <div className="if-box">
      <div className="if-tools"><div className="if-seg">{["All","Enabled","Disabled"].map(f=>
        <button key={f} aria-pressed={filter===f} onClick={()=>choose(f)}>{f} <span>{f==="All"?g.interfaces.length:g.interfaces.filter(n=>n.enabled===(f==="Enabled")).length}</span></button>
      )}</div><label className="if-find"><SymbolIcon kind="search"/><input type="search" aria-label="Search interfaces" placeholder="Search port, IP or MAC" value={query} onChange={e=>search(e.target.value)}/></label></div>
      <div className="if-scroll"><table aria-label="Network interfaces"><thead><tr>{["Interface","Status","IPv4 address","Mode","MTU","Enabled",""].map(h=><th key={h}>{h}</th>)}</tr></thead>
        <tbody>{list.map(n=>{
          const p=find(n);
          const editable=g.standalone&&(n.primary||selectable(n));
          const occupied=cfg.ports.some(c=>c.name===n.name&&c.mac!==n.mac);
          return <tr key={n.name+n.mac}>
            <td><div className="if-id"><span className="if-port"><SymbolIcon kind="port"/></span><div>
              <strong>{n.name}{n.primary&&<span className="if-primary"><SymbolIcon kind="lock"/>Primary</span>}</strong>
              <small>{n.role==="Available"?"Unassigned":n.role} · {n.mac}</small></div></div></td>
            <td data-title="Status">{stateBadge(n)}</td>
            <td data-title="IPv4 address"><span className="if-ip">{n.addresses.join(", ")||p?.address||"—"}</span>{!n.enabled&&p?.address&&<small>Saved address</small>}{n.gateway&&<small>Via {n.gateway}</small>}</td>
            <td data-title="Mode">{n.mode==="dhcp"?"DHCP":n.mode==="static"?"Static":"Unassigned"}</td>
            <td data-title="MTU">{n.mtu}</td>
            <td data-title="Enabled"><button className="if-switch" type="button" role="switch" aria-label={"Enable "+n.name} aria-checked={n.enabled}
              title={n.primary?"Primary management must remain enabled":!selectable(n)?"System managed":(n.enabled?"Disable ":"Enable ")+n.name}
              disabled={blocked||!selectable(n)||occupied} onClick={()=>toggle(n)}><span/></button></td>
            <td>{editable&&!occupied?<button className="if-edit" aria-label={"Edit "+n.name} disabled={blocked} onClick={()=>open({nic:n,port:p,rev:g.revision})}>
              <SymbolIcon kind="edit"/>Edit</button>:<small>Protected</small>}</td>
          </tr>;
        })}</tbody></table></div>
      {!list.length&&<p className="if-empty">No interfaces match these filters.</p>}
      <footer><span>{list.length} of {g.interfaces.length} interfaces</span><span>Last scan {new Date(g.time*1000).toLocaleTimeString()}</span></footer>
    </div>
    <div className="if-tip"><SymbolIcon kind="lock"/><p>The primary management port stays enabled. New adapters appear automatically after the appliance detects them.</p></div>
    {cfg.ports.filter(p=>!g.interfaces.some(n=>p.name===n.name&&p.mac===n.mac)).map(p=>
      <div className="if-alert" key={p.mac}>Missing port {p.name} · {p.mac} {cfg.routes.some(r=>r.interface===p.name)?
        <a href="/settings?tab=routing">Review routes</a>:<button className="ghost" disabled={blocked} onClick={()=>save({...cfg,ports:cfg.ports.filter(c=>c!==p)},"Forget missing port "+p.name+"?")}>Forget port</button>}</div>)}
    {editor&&<PortPanel {...{editor,g,data,blocked,busy,save,manage,withPort,message}} close={()=>open(undefined)}/>}
  </section>;
}

function PortPanel({editor,g,data,blocked,busy,save,manage,withPort,message,close}:{
  editor:Editor;g:Snapshot;data:Maintenance;blocked:boolean;busy:boolean;save:Props["save"];manage:Props["manage"];
  withPort:(p:Port)=>Config;message:string;close:()=>void;
}){
  const {nic:n,port}=editor;
  const dialog=useRef<HTMLDialogElement>(null);
  useEffect(()=>{const el=dialog.current!;el.showModal();return()=>el.close()},[]);
  const current=n.addresses.find(a=>a.split("/")[0]===data.directory?.address)||n.addresses[0]||"";
  const initial=port?.address||current;
  const [address,setIP]=useState(initial.split("/")[0]);
  const [prefix,setPrefix]=useState(initial.split("/")[1]||"24");
  const [gateway,setGateway]=useState(n.gateway||"");
  const [dns,setDNS]=useState(data.managed?.static?.dns||"");
  const [mode,setMode]=useState<"dhcp"|"static">(port?.mode||(port?.address||n.mode==="static"?"static":"dhcp"));
  const [on,enable]=useState(port?.enabled??(n.primary||n.enabled));
  const [submitted,submit]=useState(false);
  const changed=editor.rev!==g.revision||!g.interfaces.some(i=>i.name===n.name&&i.mac===n.mac&&i.role===n.role);
  const routes=g.config.routes.filter(r=>r.interface===n.name);
  const disabled=blocked||changed;
  async function apply(){
    if(disabled)return;
    submit(true);
    if(n.primary){
      if(!await confirmAction({title:"Test the management address?",body:"The new settings are tried for 90 seconds. The browser may briefly disconnect.",action:"Start test"}))return;
      if(await manage("static-trial",mode==="dhcp"?{mode}:{prefix:Number(prefix),gateway,dns}))close();
      return;
    }
    const next:Port={name:n.name,mac:n.mac,mode,enabled:on,address:mode==="static"?address+"/"+prefix:""};
    if(await save(withPort(next),"Save "+n.name+" as "+(on?(next.address||"DHCP"):"disabled")+"?"))close();
  }
  return <dialog ref={dialog} className="if-panel" aria-label={"Configure "+n.name} onCancel={e=>{e.preventDefault();if(!busy)close()}}>
    <form onSubmit={e=>{e.preventDefault();apply()}}>
      <header><div><small>{n.primary?"Primary management":"Gateway interface"}</small><h2>{n.name}</h2></div>
        <button type="button" className="if-edit" aria-label="Close editor" onClick={close} disabled={busy}><SymbolIcon kind="close"/></button></header>
      <div className="if-body">
        <div className="if-facts">{stateBadge(n)}<span>{n.mac}</span><span>MTU {n.mtu}</span></div>
        <div className="if-control"><strong>Enable interface</strong><button type="button" className="if-switch" role="switch" aria-label="Enable interface" aria-checked={on} disabled={disabled||n.primary} onClick={()=>enable(!on)}><span/></button></div>
        {n.primary&&<p>Management must remain enabled. Keep the current IP to preserve console and registration access.</p>}
        <h3>IPv4 configuration</h3>
        <div className="if-seg if-mode">{(["dhcp","static"] as const).map(m=>
          <button key={m} type="button" disabled={disabled} aria-pressed={mode===m} onClick={()=>setMode(m)}>{m==="static"?"Static IP":"DHCP"}</button>)}</div>
        {mode==="static"?<>
          <div className="if-fields"><label>IPv4 address<input required readOnly={n.primary} maxLength={15} placeholder="172.20.8.1" value={address} onChange={e=>setIP(e.target.value.trim())}/></label>
            <label>Prefix length<input type="number" required min={8} max={30} value={prefix} onChange={e=>setPrefix(e.target.value)}/></label></div>
          {n.primary?<><label>Default gateway<input required maxLength={15} value={gateway} onChange={e=>setGateway(e.target.value.trim())}/></label>
            <label>DNS server<input required maxLength={15} value={dns} placeholder="DNS server IPv4" onChange={e=>setDNS(e.target.value.trim())}/></label></>:<p>Use an unused private address. Set next hops individually in the routing table.</p>}
        </>:<p>{n.primary?"Reserve "+address+" for this MAC on your DHCP server first. A different address triggers automatic rollback.":"Obtain a private IPv4 address automatically. DHCP cannot replace the appliance’s management gateway or DNS."}</p>}
        {n.primary?<div className="if-info">Test for 90 seconds, then confirm or revert. Unconfirmed changes roll back automatically.</div>:<>
          <div className="if-control"><strong>Client routes · {routes.length}</strong>{port&&on&&n.up&&n.addresses.length>0&&<a href={"/settings?tab=routing&port="+n.name}>Add route →</a>}</div>
          {routes.map(r=><p key={r.prefix}>{r.prefix} · {r.via||"Direct"}</p>)}
          {routes.length>0&&<p>Disabling pauses forwarding. Saved routes resume when enabled on a compatible subnet.</p>}
          {!port&&<p>Saving moves this port into the isolated gateway and replaces its current OS settings.</p>}
          {port&&!routes.length&&<button type="button" className="ghost" disabled={disabled} onClick={async()=>{submit(true);if(await save({...g.config,ports:g.config.ports.filter(p=>p.name!==n.name)},"Return "+n.name+" to the operating system?"))close()}}>Release port</button>}
        </>}
        {changed&&<p role="alert">The interface changed. Close and reopen this editor.</p>}
        {submitted&&message&&<div role="alert" className="if-alert">{message}</div>}
      </div>
      <footer><button type="button" className="ghost" onClick={close} disabled={busy}>Cancel</button>
        <button type="submit" disabled={disabled}>{busy?"Applying…":n.primary?"Test settings":"Save changes"}</button></footer>
    </form>
  </dialog>;
}
