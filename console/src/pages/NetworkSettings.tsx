import { RecordTable } from "../recordTable";
import {useState} from "react";
import {Device,api,when} from "../api";
import {confirmAction,Err} from "../ui";

export type Fabric={pool:string;addresses:Record<string,string>;auto_join:boolean;discoverable:boolean;invitations:number;relays:string[]};


type Props={id:string;tab:string;config:Fabric;devices:Device[];canConfigure:boolean;canInvite:boolean;reload:()=>void};
export function NetworkSettings({id,tab,config,devices,canConfigure,canInvite,reload}:Props){
 const [pool,setPool]=useState(config.pool);
 const [auto,setAuto]=useState(config.auto_join);
 const [discover,setDiscover]=useState(config.discoverable);
 const [busy,wait]=useState(false);
 const [error,err]=useState<string|null>(null);
 const [invitation,show]=useState<{link:string;expires:number}|null>(null);
 const [copied,copy]=useState(false);
 const path="/networks/"+id;
 const changed=pool!==config.pool||auto!==config.auto_join||discover!==config.discoverable;
 async function action(fn:()=>Promise<void>){
  wait(true);err(null);
  try{await fn()}catch(e){err((e as Error).message)}finally{wait(false)}
 }
 const save=()=>action(async()=>{
   if(config.pool&&pool!==config.pool&&!await confirmAction({title:"Change the address pool?",body:"Every member of this network gets a new address and its adapter reconnects.",action:"Reassign addresses",danger:true}))return;
   await api.put(path+"/fabric",{pool:pool.trim(),auto_join:auto,discoverable:discover});reload();
 });
 const submit=canConfigure&&<button disabled={busy||!changed} onClick={save}>Apply changes</button>;
 const members=Object.entries(config.addresses);
 const total=config.pool?2**(32-Number(config.pool.split("/")[1]))-2:0;
 return <><Err msg={error}/>
 {tab==="ip"?<>
  <section className="card stack">
   <div className="line"><h2>IPv4 address pool</h2><span className="badge">{config.pool?"Dedicated adapter":"Shared mesh"}</span></div>
   <p className="muted">An approved member receives a stable address on a separate virtual adapter. Firewall rules still apply. Requires client 0.0.30 or later.</p>
   <div className="row wrap"><label>Private IPv4 subnet<input aria-label="Private IPv4 subnet" disabled={!canConfigure} placeholder="10.54.0.0/24" value={pool} onChange={e=>setPool(e.target.value)}/></label>
    {canConfigure&&<button className="ghost" disabled={!pool} onClick={()=>setPool("")}>Use shared mesh</button>}{submit}</div>
   <small className="muted">Choose /16 through /29. Avoid local LANs, existing network pools and routed subnets.</small>
   {total>0&&<><progress value={members.length} max={total}/><span>{members.length} allocated · {total-members.length} available</span></>}
  </section>
  <section className="card"><h2>Address assignments</h2>
    {members.length?<RecordTable id="addresses" label="Dedicated addresses"><thead><tr><th>Device</th><th>Pool address</th><th>Network IP</th><th>Client</th><th>State</th></tr></thead>
     <tbody>{members.map(([device,ip])=>{const d=devices.find(x=>x.id===device);return <tr key={device}>
      <td><a href={"/devices?device="+device}>{d?.name||device}</a></td><td>{ip}</td><td>{d?.ip}</td><td>{d?.client_version||"—"}</td><td>{d?.state!=="approved"?"Approval required":d.quarantine?"Quarantined":d.online?"Online":"Offline"}</td>
     </tr>})}</tbody></RecordTable>:<p className="empty">No dedicated addresses assigned.</p>}
  </section>
 </>:<>
  <section className="card stack">
   <div className="line"><h2>Join a network</h2><span className={"badge "+(config.discoverable?"approved":"")}>{config.discoverable?"Discovery enabled":"Enrolled devices only"}</span></div>
   <div className="net-id"><code>{id}</code><button className="ghost" onClick={()=>action(async()=>{await navigator.clipboard.writeText(id);copy(true)})}>{copied?"Copied":"Copy ID"}</button></div>
   <p>Install <a href="/devices">Windows Connect</a>, open ZenTrust, paste the ID or invitation and select Request access. New devices wait under <a href="/devices?tab=approvals">Approvals</a>.</p>
   <label className="check"><input type="checkbox" checked={discover} disabled={!canConfigure} onChange={e=>setDiscover(e.target.checked)}/>Allow new devices to find this network by ID</label>
   <p className="muted">The client contacts only trusted controllers configured by your organization. An ID alone never approves a device.</p>
   <label className="check"><input type="checkbox" checked={auto} disabled={!canConfigure} onChange={e=>setAuto(e.target.checked)}/>Automatically accept approved devices owned by active users</label>
   <p className="muted">Only enable this for networks open to every active user. Firewall rules and health checks still apply.</p>
   <div>{submit}</div>
  </section>
  <section className="card stack">
    <div className="line"><h2>Single-use invitations</h2><span className="muted">{config.invitations} outstanding at last refresh</span></div>
    <p>Membership invitations expire after 15 minutes. Share privately with the intended recipient. The device still requires approval.</p>
    {canInvite&&<div className="row wrap">
     <button disabled={busy} onClick={()=>action(async()=>{show(await api.post<{link:string;expires:number}>(path+"/invitations",{}));copy(false)})}>Create invitation</button>
     <button className="ghost" disabled={busy||!(invitation||config.invitations)} onClick={()=>action(async()=>{if(await confirmAction({title:"Cancel outstanding invitations?",body:"All unused invitations for this network stop working.",action:"Cancel invitations",danger:true})){await api.del(path+"/invitations");show(null);reload()}})}>Cancel outstanding</button>
    </div>}
    {invitation&&<div className="net-id"><span>Private invitation · Expires {when(invitation.expires)}</span><button className="ghost" onClick={()=>action(async()=>{await navigator.clipboard.writeText(invitation.link);copy(true)})}>{copied?"Copied":"Copy invitation"}</button></div>}
  </section>
 </>}</>
}
