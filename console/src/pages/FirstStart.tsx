import { useState, useEffect } from "react";
import { api,type Me } from "../api";
import { confirmAction, useLoad } from "../ui";
import "./FirstStart.css";

const path="/v1/appliance/maintenance";
type IP = {adapter:string;prefix:number;gateway:string;dns:string;until:number};
type Managed = {request?:object;enrolled?:boolean;tenant?:string;network?:string;tunnel?:boolean;lease?:number;static?:IP;trial?:IP};
type State={managed?:Managed;state:string;message?:string;directory?:{
 cloud?:boolean;paused?:boolean;ready?:number;connected:boolean;seen?:number;id?:string;address:string;agent?:boolean;installed?:boolean;
}};
export default function FirstStart(){
 const {data:me}=useLoad(()=>api.get<Me>("/me"));
 if(me?.role!=="owner"||(!me.mfa_ok&&(me.mfa_required||me.totp_enabled)))return null;
 return <Guide/>;
}
function Guide(){
 const {data,reload}=useLoad(()=>api.get<State>(path));
 const [code,setCode]=useState("");
 const [wait,setWait]=useState(false);
 const [error,setError]=useState("");
 const d=data?.directory;
 const m=data?.managed;
 const [gateway,setGateway]=useState("");
 const [dns,setDns]=useState("");
 const [prefix,setPrefix]=useState("24");
 const [now,setNow]=useState(Date.now()/1000);
 useEffect(()=>{const id=setInterval(()=>setNow(Date.now()/1000),1000);return ()=>clearInterval(id)},[]);
 const left=Math.max(0,Math.ceil((m?.trial?.until||0)-now));
 useEffect(()=>{if(m?.trial&&!left)reload()},[left,!!m?.trial,reload]);
 useEffect(()=>{const t=setInterval(reload,wait?1600:30000);return ()=>clearInterval(t)},[wait,reload]);
 useEffect(()=>{if(data&&data.state!=="busy")setWait(false)},[data]);
 if(!d)return null;
 const busy=wait||data?.state==="busy";
 const fresh=d.connected&&Date.now()/1000-(d.seen??0)<(d.cloud?130:210);
 async function act(action:string,profile?:object){
  setWait(true);setError("");
  try{
   await api.post(path,{action,profile,...(action==="register-controller"?{activation:code.trim()}: {})});
   setCode("");reload();
  }catch{setError("Request unavailable. Check the appliance service and retry.");setWait(false)}
 }
 return <section className="zt-start" aria-label="First steps">
  <header><div><small>FIRST STEPS</small><h2>Connect your appliance</h2></div>
   <span data-ready={fresh}>{fresh?"Registered":d.connected?"Check connection":"Local only"}</span></header>
  <div className="zt-steps">
   <article><strong>1 · Zentryc directory</strong>
   {d.cloud?<><p>{d.paused?"Cloud paused":fresh?"Registered automatically":"Connecting to Zentryc…"}</p><a href="/settings?tab=cloud">Cloud connectivity</a></>:<>   {d.connected?<><p>Controller <code>{d.id}</code><br/>Last check-in {new Date((d.seen??0)*1000).toLocaleString()}</p>
    <button disabled={busy} onClick={()=>act("refresh-registration")}>Check connection</button>{" "}
    <button className="ghost" disabled={busy||m?.enrolled} title={m?.enrolled?"Leave managed services first":""} onClick={async()=>{if(await confirmAction({title:"Disconnect from the Zentryc directory?",body:"This directory entry is removed. You will need a new activation code to register again.",action:"Disconnect",danger:true}))act("disconnect-controller")}}>Disconnect</button></>:<>
    <p>Use the one-time code on your <a href="https://zentryc.com/zentrust/downloads/appliance/" target="_blank" rel="noreferrer">download receipt</a>. Zentryc receives your device API address, TLS pin, version and check-in time.</p>
    <label>Activation code<input autoComplete="off" spellCheck={false} type="password" value={code} placeholder="32 characters" onChange={e=>setCode(e.target.value)}/></label>
    <button disabled={busy||!/^[0-9a-f]{32}$/i.test(code.trim())} onClick={()=>act("register-controller")}>Register controller</button></>}</>}
   </article>
   <article><strong>2 · Connect a device</strong>{d.cloud?<><p>Enable discovery in your network and enter the ID in ZenTrust Connect.</p><a href="/devices">Review devices</a></>:<><p>Device API <code>{d.address}:8443</code>. Devices need a route to this address. Directory registration does not open a tunnel.</p>
    {d.installed?<a className="button" href="/devices">Open devices</a>:d.agent&&fresh?<button disabled={busy} onClick={async()=>{if(await confirmAction({title:"Enable the Windows download?",body:"The approved lab MSI is installed into the download catalog. The controller will restart briefly.",action:"Enable download"}))act("fetch-agent")}}>Enable Windows download</button>:<a href="https://zentryc.com/zentrust/downloads/windows/" target="_blank" rel="noreferrer">Request Windows agent</a>}
    <p>Create a <a href="/setup-keys">setup key</a> and approve the device in <a href="/devices">Devices</a>.</p></>}</article>
   <article><strong>3 · Control access</strong><p>Assign approved devices to a <a href="/networks">network</a>. Set required software in <a href="/health-checks">Health policies</a>.</p>
    <a href="/firewall-rules">Configure access rules</a><p><a href="/simulator">Test policy decisions</a> before enforcing them.</p></article>
  </div>
  <div className="zt-steps zt-extended">
   <article>
    <strong>Management address</strong>
    <p><code>{d.address}</code> · {m?.static?"Static IPv4":"Current IPv4"}</p>
    {m?.static&&<p>{m.static.adapter} /{m.static.prefix} · Gateway {m.static.gateway} · DNS {m.static.dns}</p>}
    {left>0?<><p>Reconnect and verify DNS before confirming. Settings revert in {left}s.</p>
     <button disabled={busy} onClick={()=>act("static-confirm")}>Keep settings</button>{" "}
     <button className="ghost" disabled={busy} onClick={()=>act("static-cancel")}>Revert now</button></>:
     <details><summary>Configure static IPv4</summary>
      <p>Reserve this address outside the dynamic pool first. To use a different IP, choose it at first boot. A 90-second trial protects your connection.</p>
      <form onSubmit={e=>{e.preventDefault();act("static-trial",{prefix:Number(prefix),gateway,dns})}}>
       <label>Prefix length<input required type="number" min="8" max="30" value={prefix} onChange={e=>setPrefix(e.target.value)}/></label>
       <label>IPv4 gateway<input required value={gateway} onChange={e=>setGateway(e.target.value)} maxLength={15}/></label>
       <label>DNS server<input required value={dns} onChange={e=>setDns(e.target.value)} maxLength={15}/></label>
       <button type="submit" disabled={busy}>Test static settings</button>
      </form></details>}
   </article>
   {d.cloud?<><article><strong>Managed services</strong><p>Stable channel · Signed updates</p><a href="/settings?tab=updates">Updates</a> · <a href="/settings?tab=license">License</a></article>
   <article><strong>Outbound NAT tunnel</strong><p>{fresh&&d.ready?"Connected":d.paused?"Paused":"Waiting for lease"}</p><a href="/settings?tab=cloud">View status</a></article></>:<>
   <article><strong>Managed services</strong>
    {m?.enrolled?<><p>Signed OTA · Lab channel<br/>Tenant <code>{m.tenant}</code></p>
      <p>Use Software updates to check, back up and install. Updates require your confirmation.</p>
      <button className="ghost" disabled={busy||left>0} onClick={async()=>{if(await confirmAction({title:"Leave managed services?",body:"The tunnel stops and update enrollment is removed. A new signed approval will be required.",action:"Leave managed services",danger:true}))act("leave-managed")}}>Leave managed services</button></>:
     <><p>Register first. Save the public request for your operator and import the signed approval within five minutes. Your private key stays on the appliance.</p>
      <button disabled={!fresh||busy||left>0} onClick={()=>act("prepare-managed")}>Prepare enrollment</button>
      {m?.request&&<><p><a download="zentrust-request.json" href={"data:application/json;charset=utf-8,"+encodeURIComponent(JSON.stringify(m.request))}>Download request</a></p>
      <label>Import signed approval<input type="file" accept=".json" disabled={busy||!fresh||left>0} onChange={async e=>{
        const file=e.target.files?.[0];e.target.value="";if(!file)return;
        try{if(file.size>4096)throw Error();const spec=JSON.parse(await file.text());
        if(await confirmAction({title:"Enroll in signed lab updates?",body:"This controller will receive signed lab updates.",action:"Enroll"}))await act("enroll-managed",spec)}
        catch{setError("Choose the signed approval JSON supplied by your operator.")}
      }}/></label></>}</>}
   </article>
   <article><strong>Outbound NAT tunnel</strong>
    <p>{m?.tunnel?((m.lease||0)>now?"Connected · Lease verified":"Waiting for renewal"):m?.enrolled?"Off":"Requires managed enrollment"}</p>
    <p>Only approved agents can reach the device API through Zentryc. Management access remains private.</p>
    {m?.network&&<p>Discovery network <code>{m.network}</code></p>}
    <button disabled={busy||!m?.enrolled||left>0} onClick={()=>act(m?.tunnel?"stop-tunnel":"start-tunnel")}>{m?.tunnel?"Stop tunnel":"Enable tunnel"}</button>
   </article></>}
  </div>
  <div aria-live="polite">{busy?"Contacting appliance…":error||(data?.state==="failed"?"Action failed. Check the network settings, registration and approval expiry.":"")}</div>
 </section>
}
