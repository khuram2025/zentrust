import { useEffect, useRef, useState } from "react";
import { api, type Me } from "../api";
import { useLoad } from "../ui";

const sides = ["ztwest","zteast"] as const;
type Side = typeof sides[number];
type Port = {mode:"static"|"ospf"|"bgp";address:string; peer:string; learn:string[]; static:string[]; local_as?:number; remote_as?:number};
type Config = {ports:Record<Side,Port>;tcp:number[];udp:number[];icmp:boolean};
type RoutingState = {config:Config;revision:string;watch:number;result:string;pending:boolean};
type Reply = {routing?: RoutingState;state:string};
const path = "/v1/appliance/maintenance";
const list = (v:string) => v.split(/[\s,]+/).filter(Boolean);
const ipv4 = (s:string) => s.split(".").length===4 && s.split(".").every(o=>/^(0|[1-9]\d{0,2})$/.test(o)&&+o<=255);

function parse(form:HTMLFormElement, modes:Record<Side,Port["mode"]>) {
  const data = new FormData(form);
  const get = (name:string)=>String(data.get(name)??"").trim();
  const services = (name:string)=>{
    const nums=list(get(name)).map(Number);
    if(nums.length>32 || nums.some(n=>!Number.isInteger(n)||n<1||n>65535))throw Error("Enter up to 32 ports between 1 and 65535.");
    return [...new Set(nums)].sort((a,b)=>a-b);
  };
  const cfg:Config={ports:{} as Record<Side,Port>,tcp:services("tcp"),udp:services("udp"),icmp:data.has("icmp")};
  for(const side of sides){
    const mode=modes[side];
    const val=(key:string)=>get(side+key);
    const port:Port={mode,address:val("address"),peer:val("peer"),static:list(val("static")),learn:mode==="static"?[]:list(val("learn"))};
    if(!port.address.endsWith("/30") || !ipv4(port.address.slice(0,-3)) || !ipv4(port.peer))throw Error("Enter a /30 interface address and a valid IPv4 peer for "+side+".");
    for(const p of [...port.static,...port.learn]){
      if(!ipv4(p.split("/")[0]) || !/\/(1[6-9]|2\d|3[0-2])$/.test(p)) throw Error("Use private IPv4 networks with /16 to /32 masks.");
    }
    if(mode==="bgp"){
      port.local_as=Number(val("local_as"));port.remote_as=Number(val("remote_as"));
      if(port.local_as===port.remote_as || [port.local_as,port.remote_as].some(v=>!Number.isInteger(v)||v<64512||v>65534))throw Error("Use two different private AS numbers from 64512 to 65534.");
    }
    cfg.ports[side]=port;
  }
  return cfg;
}

function summarize(a:Config,b:Config) {
  const out:string[]=[];
  function diff(label:string,x:unknown,y:unknown){
    const fmt=(v:unknown)=>Array.isArray(v)?v.join(", ")||"None":typeof v==="boolean"?v?"Allow":"Block":String(v??"None");
    if(fmt(x)!==fmt(y))out.push(label+" · "+fmt(x)+" → "+fmt(y));
  }
  for(const side of sides){
    const labels={address:"Address",peer:"Peer",mode:"Protocol",local_as:"Local AS",remote_as:"Peer AS",static:"Static",learn:"Import"};
    for(const k of Object.keys(labels) as (keyof Port)[])diff(side+" / "+labels[k],a.ports[side][k],b.ports[side][k]);
  }
  for(const k of ["tcp","udp","icmp"] as const)diff(k.toUpperCase(),a[k],b[k]);
  return out;
}

export default function RouteEditor(){
  const {data:me}=useLoad(()=>api.get<Me>("/me"));
  if(me?.role!=="owner"||(!me.mfa_ok&&(me.mfa_required||me.totp_enabled)))return null;
  return <Editor/>;
}

function Editor(){
  const {data:status,error,reload}=useLoad(()=>api.get<Reply>(path));
  const [editing,setEditing]=useState<RoutingState|null>(null);
  const [modes,setModes]=useState<Record<Side,Port["mode"]>>({ztwest:"static",zteast:"static"});
  const [draft,setDraft]=useState<Config|null>(null);
  const [issue,setIssue]=useState("");
  const [waiting,setWaiting]=useState(false);
  const dialog=useRef<HTMLDialogElement>(null);
  const current=status?.routing;
  const online=current && Math.abs(Date.now()/1000-current.watch)<35 && !error;
  const changes=editing && draft?summarize(editing.config,draft):[];
  useEffect(()=>{const t=setInterval(reload,waiting?1800:12000);return ()=>clearInterval(t)},[waiting,reload]);
  useEffect(()=>{
    if(!waiting||!status||status.state==="busy"||current?.pending)return;
    if(status.state==="failed"||current?.result==="rejected"){
      setWaiting(false);setIssue("Change rejected. Check network overlap, peer authentication and replication. Verify both nodes before retrying.");
    }else if(current?.revision!==editing?.revision && current?.result==="applied"){
      setWaiting(false);dialog.current?.close();
    }
  },[status]);
  function open(){
    if(!current)return;
    setEditing(current);setIssue("");setDraft(null);
    setModes({ztwest:current.config.ports.ztwest.mode,zteast:current.config.ports.zteast.mode});
    dialog.current?.showModal();
  }
  async function apply(){
    if(!draft||!editing||!online||!changes.length)return;
    setIssue("");setWaiting(true);
    try{
      await api.post(path,{action:"configure-routing",release:editing.revision,routing:draft});
      reload();
    }catch(e){setIssue((e as Error).message);setWaiting(false)}
  }
  return <>
    <div className="rt-toolbar">
      <span className={online?"badge approved":"badge pending"}>{online?"HA monitor online":"HA monitor unavailable"}</span>
      {current?.pending?<span role="status">Applying to both nodes…</span>:current?.result==="applied"?<span>Configuration synchronized</span>:null}
      <button onClick={open} disabled={!online||waiting||current?.pending||status?.state==="queued"||status?.state==="busy"}>Configure routing</button>
    </div>
    <dialog ref={dialog} className="rt-editor" aria-labelledby="rt-title" onClose={()=>{setEditing(null);setWaiting(false)}} onCancel={e=>{if(waiting)e.preventDefault()}}>
      {editing && <form onSubmit={e=>{e.preventDefault();try{setIssue("");setDraft(parse(e.currentTarget,modes))}catch(ex){setIssue((ex as Error).message)}}}>
        <header><div><small>Appliance / Routing</small><h2 id="rt-title">{draft?"Review changes":"Configure routing"}</h2></div>
          <button type="button" disabled={waiting} aria-label="Close editor" onClick={()=>dialog.current?.close()}>×</button></header>
        <div className="rt-body" hidden={!!draft}>
          <p>Both appliances use this route. Only the active node forwards traffic.</p>
          {sides.map(side=>{
            const p=editing.config.ports[side],mode=modes[side];
            return <fieldset key={side}><legend>{side}</legend>
              <div className="rt-grid">
                <label>Protocol<select aria-label={side+" protocol"} name={side+"mode"} value={mode} onChange={e=>setModes({...modes,[side]:e.target.value})}>
                  <option value="static">Static only</option><option value="ospf">OSPFv2 · Area 0</option><option value="bgp">External BGP</option></select></label>
                <div className="rt-key">Authentication<b>{mode==="bgp"?"TCP MD5":mode==="ospf"?"HMAC-SHA-256":"No adjacency"}</b></div>
                <label>Interface IPv4 /30<input name={side+"address"} defaultValue={p.address}/></label>
                <label>Peer IPv4<input name={side+"peer"} defaultValue={p.peer}/></label>
                {mode==="bgp"&&<><label>Local AS<input name={side+"local_as"} defaultValue={p.local_as}/></label><label>Peer AS<input name={side+"remote_as"} defaultValue={p.remote_as}/></label></>}
                <label>Static routes<input name={side+"static"} defaultValue={p.static.join(", ")} placeholder="Private CIDRs"/></label>
                {mode!=="static"&&<label>Allowed imports<input name={side+"learn"} defaultValue={p.learn.join(", ")} placeholder="Exact CIDRs"/></label>}
              </div>
            </fieldset>
          })}
          <p>Separate prefixes with commas. Only the listed networks are exported to the opposite peer. Operators provision peer keys separately.</p>
          <fieldset><legend>Transit services</legend><div className="rt-grid">
            <label>TCP ports<input name="tcp" defaultValue={editing.config.tcp.join(", ")}/></label>
            <label>UDP ports<input name="udp" defaultValue={editing.config.udp.join(", ")}/></label>
          </div><label className="rt-check"><input type="checkbox" name="icmp" defaultChecked={editing.config.icmp}/> Allow ICMP echo</label>
          <p>Applies in both directions. Other new flows are denied.</p></fieldset>
        </div>
        {draft && <div className="rt-body"><h3>Active and standby</h3>
          {changes.length?<ul>{changes.map(c=><li key={c}>{c}</li>)}</ul>:<p>No changes to apply.</p>}
          <p>Changing peer settings restarts routing. Connections may pause while the sessions recover.</p></div>}
        {issue&&<p className="rt-error" role="alert">{issue}</p>}
        {current?.revision!==editing.revision&&!waiting&&<p className="rt-error" role="alert">Settings changed. Close and reopen the editor.</p>}
        <footer>{waiting&&<span role="status">Checking both nodes…</span>}
          {draft?<><button type="button" disabled={waiting} onClick={()=>{setDraft(null);setIssue("")}}>Back</button>
          <button className="rt-save" type="button" disabled={waiting||!online||current?.revision!==editing.revision||!changes.length} onClick={apply}>Apply to pair</button></>:<button className="rt-save" type="submit">Review changes</button>}</footer>
      </form>}
    </dialog>
  </>;
}
