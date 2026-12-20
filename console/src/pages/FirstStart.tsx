import { useState, useEffect } from "react";
import { api,type Me } from "../api";
import { useLoad } from "../ui";
import "./FirstStart.css";

const path="/v1/appliance/maintenance";
type State={state:string;message?:string;directory?:{
 connected:boolean;seen?:number;id?:string;address:string;agent?:boolean;installed?:boolean;
}};
export default function FirstStart(){
 const {data:me}=useLoad(()=>api.get<Me>("/me"));
 if(me?.role!=="owner"||!me.mfa_ok||!me.totp_enabled)return null;
 return <Guide/>;
}
function Guide(){
 const {data,reload}=useLoad(()=>api.get<State>(path));
 const [code,setCode]=useState("");
 const [wait,setWait]=useState(false);
 const [error,setError]=useState("");
 const d=data?.directory;
 useEffect(()=>{const t=setInterval(reload,wait?1600:30000);return ()=>clearInterval(t)},[wait,reload]);
 useEffect(()=>{if(data&&data.state!=="busy")setWait(false)},[data]);
 if(!d)return null;
 const busy=wait||data?.state==="busy";
 const fresh=d.connected&&Date.now()/1000-(d.seen??0)<210;
 async function act(action:string){
  setWait(true);setError("");
  try{
   await api.post(path,{action,...(action==="register-controller"?{activation:code.trim()}: {})});
   setCode("");reload();
  }catch{setError("Request unavailable. Check the appliance service and retry.");setWait(false)}
 }
 return <section className="zt-start" aria-label="First steps">
  <header><div><small>FIRST STEPS</small><h2>Connect your appliance</h2></div>
   <span data-ready={fresh}>{fresh?"Registered":d.connected?"Check connection":"Local only"}</span></header>
  <div className="zt-steps">
   <article><strong>1 · Zentryc directory</strong>
   {d.connected?<><p>Controller <code>{d.id}</code><br/>Last check-in {new Date((d.seen??0)*1000).toLocaleString()}</p>
    <button disabled={busy} onClick={()=>act("refresh-registration")}>Check connection</button>{" "}
    <button className="ghost" disabled={busy} onClick={()=>{if(confirm("Remove this directory entry? You will need a new activation code to register again."))act("disconnect-controller")}}>Disconnect</button></>:<>
    <p>Use the one-time code on your <a href="https://zentryc.com/zentrust/downloads/appliance/" target="_blank" rel="noreferrer">download receipt</a>. Zentryc receives your device API address, TLS pin, version and check-in time.</p>
    <label>Activation code<input autoComplete="off" spellCheck={false} type="password" value={code} placeholder="32 characters" onChange={e=>setCode(e.target.value)}/></label>
    <button disabled={busy||!/^[0-9a-f]{32}$/i.test(code.trim())} onClick={()=>act("register-controller")}>Register controller</button></>}
   </article>
   <article><strong>2 · Connect a device</strong><p>Device API <code>{d.address}:8443</code>. Devices need a route to this address. Directory registration does not open a tunnel.</p>
    {d.installed?<a className="button" href="/devices">Open devices</a>:d.agent&&fresh?<button disabled={busy} onClick={()=>{if(confirm("Install the approved lab MSI into the download catalog? The controller will restart briefly."))act("fetch-agent")}}>Enable Windows download</button>:<a href="https://zentryc.com/zentrust/downloads/windows/" target="_blank" rel="noreferrer">Request Windows agent</a>}
    <p>Create a <a href="/setup-keys">setup key</a> and approve the device in <a href="/devices">Devices</a>.</p></article>
   <article><strong>3 · Control access</strong><p>Assign approved devices to a <a href="/networks">network</a>. Set required software in <a href="/device-health">Health policies</a>.</p>
    <a href="/access-rules">Configure access rules</a><p><a href="/simulator">Test policy decisions</a> before enforcing them.</p></article>
  </div>
  <div aria-live="polite">{busy?"Contacting appliance…":error||(data?.state==="failed"?"Action failed. Verify the code, date, DNS and HTTPS access to zentryc.com.":"")}</div>
 </section>
}
