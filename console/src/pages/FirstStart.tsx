import { useState, useEffect } from "react";
import { api, type Device, type Me, type Rule } from "../api";
import { confirmAction, useLoad } from "../ui";
import "./FirstStart.css";

const path="/v1/appliance/maintenance";
// dismissing the checklist is remembered in this browser only
const DISMISSED="zt-first-steps-dismissed";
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
 const devices=useLoad(()=>api.get<Device[]>("/devices"));
 const rules=useLoad(()=>api.get<Rule[]>("/rules"));
 const [code,setCode]=useState("");
 const [wait,setWait]=useState(false);
 const [error,setError]=useState("");
 const [dismissed,setDismissed]=useState(()=>localStorage.getItem(DISMISSED)==="1");
 const [reopened,reopen]=useState(false);
 const d=data?.directory;
 const m=data?.managed;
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
 const steps:[string,boolean][]=[
  ["Register with Zentryc",d.cloud?!!fresh:d.connected],
  ["Connect a device",!!devices.data?.some(x=>x.state==="approved")],
  ["Control access",!!rules.data?.length],
 ];
 const complete=steps.every(([,done])=>done);
 const loaded=!!devices.data&&!!rules.data;
 const show=reopened||(loaded&&!complete&&!dismissed);
 function close(){localStorage.setItem(DISMISSED,"1");setDismissed(true);reopen(false)}
 const status=<div aria-live="polite">{busy?"Contacting appliance…":error||(data?.state==="failed"?"Action failed. Check the network settings, registration and approval expiry.":"")}</div>;
 return <>
  {show?<section className="zt-start" aria-label="First steps">
   <header><div><small>FIRST STEPS</small><h2>Set up your appliance</h2></div>
    <span data-ready={complete}>{steps.filter(([,done])=>done).length} of {steps.length} done</span>
    <button className="ghost" onClick={close}>{complete?"Close":"Dismiss"}</button></header>
   <ol className="zt-steps">
    <li data-done={steps[0][1]}><strong>{steps[0][1]?"✓ ":"1 · "}{steps[0][0]}</strong>
    {d.cloud?<p>{d.paused?"Cloud paused":fresh?"Registered automatically":"Connecting to Zentryc…"} <a href="/settings?tab=cloud">Cloud connectivity</a></p>
     :d.connected?<p>Registered as <code>{d.id}</code>.</p>:<>
     <p>Use the one-time code on your <a href="https://zentryc.com/zentrust/downloads/appliance/" target="_blank" rel="noreferrer">download receipt</a>. Zentryc receives your device API address, TLS pin, version and check-in time.</p>
     <label>Activation code<input autoComplete="off" spellCheck={false} type="password" value={code} placeholder="32 characters" onChange={e=>setCode(e.target.value)}/></label>
     <button disabled={busy||!/^[0-9a-f]{32}$/i.test(code.trim())} onClick={()=>act("register-controller")}>Register controller</button></>}
    </li>
    <li data-done={steps[1][1]}><strong>{steps[1][1]?"✓ ":"2 · "}{steps[1][0]}</strong>{d.cloud?<><p>Enable discovery in your network and enter the ID in ZenTrust Connect.</p><a href="/devices">Review devices</a></>:<><p>Device API <code>{d.address}:8443</code>. Devices need a route to this address. Directory registration does not open a tunnel.</p>
     {d.installed?<a className="button" href="/devices">Open devices</a>:d.agent&&fresh?<button disabled={busy} onClick={async()=>{if(await confirmAction({title:"Enable the Windows download?",body:"The approved lab MSI is installed into the download catalog. The controller will restart briefly.",action:"Enable download"}))act("fetch-agent")}}>Enable Windows download</button>:<a href="https://zentryc.com/zentrust/downloads/windows/" target="_blank" rel="noreferrer">Request Windows Connect</a>}
     <p>Create a <a href="/setup-keys">setup key</a> and approve the device in <a href="/devices">Devices</a>.</p></>}</li>
    <li data-done={steps[2][1]}><strong>{steps[2][1]?"✓ ":"3 · "}{steps[2][0]}</strong><p>Assign approved devices to a <a href="/networks">network</a>. Set required software in <a href="/health-checks">Health checks</a>.</p>
     <a href="/firewall-rules">Create firewall rules</a><p>Use Preview impact in the rule editor before enforcing a change.</p></li>
   </ol>
   {status}
  </section>:loaded&&<p className="zt-reopen"><button className="link" onClick={()=>reopen(true)}>Show first steps</button>{complete?" · All steps done":""}</p>}
  <section className="zt-start zt-services" aria-label="Appliance services">
   <header><div><small>SERVICES</small><h2>Zentryc and management access</h2></div>
    <span data-ready={fresh}>{fresh?"Registered":d.connected?"Check connection":"Local only"}</span></header>
   <div className="zt-steps zt-extended">
    <article><strong>Zentryc directory</strong>
     {d.cloud?<><p>{d.paused?"Cloud paused":fresh?"Registered automatically":"Connecting to Zentryc…"}</p><a href="/settings?tab=cloud">Cloud connectivity</a></>
     :d.connected?<><p>Controller <code>{d.id}</code><br/>Last check-in {new Date((d.seen??0)*1000).toLocaleString()}</p>
      <button disabled={busy} onClick={()=>act("refresh-registration")}>Check connection</button>{" "}
      <button className="ghost" disabled={busy||m?.enrolled} title={m?.enrolled?"Leave managed services first":""} onClick={async()=>{if(await confirmAction({title:"Disconnect from the Zentryc directory?",body:"This directory entry is removed. You will need a new activation code to register again.",action:"Disconnect",danger:true}))act("disconnect-controller")}}>Disconnect</button></>
     :<p>Not registered. Register from the first steps with the code on your download receipt.</p>}
    </article>
    <article>
     <strong>Management address</strong>
     <p><code>{d.address}</code> · {m?.static?"Static IPv4":"Current IPv4"}</p>
     {m?.static&&<p>{m.static.adapter} /{m.static.prefix} · Gateway {m.static.gateway} · DNS {m.static.dns}</p>}
     {left>0&&<p role="status">A new management address is on trial for {left}s. Confirm or revert it in Interfaces.</p>}
     <a href="/settings?tab=interfaces">Change in Settings · Interfaces</a>
    </article>
    {d.cloud?<><article><strong>Managed services</strong><p>Stable channel · Signed updates</p><a href="/settings?tab=updates">Updates</a> · <a href="/settings?tab=license">License</a></article>
    <article><strong>Outbound NAT tunnel</strong><p>{fresh&&d.ready?"Connected":d.paused?"Paused":"Waiting for lease"}</p><a href="/settings?tab=cloud">View status</a></article></>:<>
    <article><strong>Managed services</strong>
     {m?.enrolled?<><p>Signed OTA · Lab channel<br/>Tenant <code>{m.tenant}</code></p>
       <p>Check, back up and install from <a href="/settings?tab=updates">Settings · Updates</a>. Updates require your confirmation.</p>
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
     <p>Only approved clients can reach the device API through Zentryc. Management access remains private.</p>
     {m?.network&&<p>Discovery network <code>{m.network}</code></p>}
     <button disabled={busy||!m?.enrolled||left>0} onClick={()=>act(m?.tunnel?"stop-tunnel":"start-tunnel")}>{m?.tunnel?"Stop tunnel":"Enable tunnel"}</button>
    </article></>}
   </div>
   {!show&&status}
  </section>
 </>;
}
