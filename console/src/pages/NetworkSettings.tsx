import {useState} from "react";
import {Device,Rule,api,when} from "../api";
import {confirmAction,Err} from "../ui";
import "./network-settings.css";

export type Fabric={pool:string;addresses:Record<string,string>;auto_join:boolean;discoverable:boolean;invitations:number;relays:string[]};

export function NetworkTabs({tab,select,id}:{tab:string;select:(s:string)=>void;id:string}){
 return <nav className="net-tabs" aria-label="Network sections">
  {[["overview","Overview"],["members","Members"],["ip","IP management"],["dns","DNS"],["routing","Routing"],["access","Access rules"],["enrollment","Enrollment"]].map(([value,label])=>
    <button key={value} className="ghost" aria-current={tab===value?"page":undefined} onClick={()=>select(value)}>{label}</button>)}
  <a href={"/health-checks?network="+id}>Health policies</a><a href={"/activity?q="+id}>Activity</a>
 </nav>
}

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
  <section className="sec-box net-config">
   <div className="sec-line"><h2>IPv4 address pool</h2><span className="sec-state gray">{config.pool?"Dedicated adapter":"Shared mesh"}</span></div>
   <p className="muted">An approved member receives a stable address on a separate virtual adapter. Network access rules still apply. Requires agent 0.0.30 or later.</p>
   <div className="row wrap"><label>Private IPv4 subnet<input aria-label="Private IPv4 subnet" disabled={!canConfigure} placeholder="10.54.0.0/24" value={pool} onChange={e=>setPool(e.target.value)}/></label>
    {canConfigure&&<button className="ghost" disabled={!pool} onClick={()=>setPool("")}>Use shared mesh</button>}{submit}</div>
   <small className="muted">Choose /16 through /29. Avoid local LANs, existing network pools and routed subnets.</small>
   {total>0&&<><progress value={members.length} max={total}/><span>{members.length} allocated · {total-members.length} available</span></>}
  </section>
  <section className="sec-box"><h2>Address assignments</h2>
    {members.length?<div className="sec-scroll"><table><thead><tr><th>Device</th><th>Network IP</th><th>Mesh IP</th><th>Agent</th><th>State</th></tr></thead>
     <tbody>{members.map(([device,ip])=>{const d=devices.find(x=>x.id===device);return <tr key={device}>
      <td><a href={"/devices?device="+device}>{d?.name||device}</a></td><td>{ip}</td><td>{d?.ip}</td><td>{d?.client_version||"—"}</td><td>{d?.state!=="approved"?"Approval required":d.quarantine?"Quarantined":d.online?"Online":"Offline"}</td>
     </tr>})}</tbody></table></div>:<p className="empty">No dedicated addresses assigned.</p>}
  </section>
 </>:<>
  <section className="sec-box net-config">
   <div className="sec-line"><h2>Join a network</h2><span className={"sec-state "+(config.discoverable?"green":"gray")}>{config.discoverable?"Discovery enabled":"Enrolled devices only"}</span></div>
   <div className="net-id"><code>{id}</code><button className="ghost" onClick={()=>action(async()=>{await navigator.clipboard.writeText(id);copy(true)})}>{copied?"Copied":"Copy ID"}</button></div>
   <p>Install the <a href="/devices">Windows agent</a>, open ZenTrust, paste the ID or invitation and select Request access. New devices must be verified in Devices.</p>
   <label className="check"><input type="checkbox" checked={discover} disabled={!canConfigure} onChange={e=>setDiscover(e.target.checked)}/>Allow new devices to find this network by ID</label>
   <p className="muted">The agent contacts only trusted controllers configured by your organization. An ID alone never approves a device.</p>
   <label className="check"><input type="checkbox" checked={auto} disabled={!canConfigure} onChange={e=>setAuto(e.target.checked)}/>Automatically accept approved devices owned by active users</label>
   <p className="muted">Only enable this for networks open to every active user. Access policies and health requirements still apply.</p>
   <div>{submit}</div>
  </section>
  <section className="sec-box net-config">
    <div className="sec-line"><h2>Single-use invitations</h2><span className="muted">{config.invitations} outstanding at last refresh</span></div>
    <p>Membership invitations expire after 15 minutes. Share privately with the intended recipient. The device still requires approval.</p>
    {canInvite&&<div className="row wrap">
     <button disabled={busy} onClick={()=>action(async()=>{show(await api.post<{link:string;expires:number}>(path+"/invitations",{}));copy(false)})}>Create invitation</button>
     <button className="ghost" disabled={busy||!(invitation||config.invitations)} onClick={()=>action(async()=>{if(await confirmAction({title:"Cancel outstanding invitations?",body:"All unused invitations for this network stop working.",action:"Cancel invitations",danger:true})){await api.del(path+"/invitations");show(null);reload()}})}>Cancel outstanding</button>
    </div>}
    {invitation&&<div className="net-id"><span>Private invitation · Expires {when(invitation.expires)}</span><button className="ghost" onClick={()=>action(async()=>{await navigator.clipboard.writeText(invitation.link);copy(true)})}>{copied?"Copied":"Copy invitation"}</button></div>}
  </section>
 </>}</>
}

export function Routing({config,devices,rules,id,canRule}:{config:Fabric;devices:Device[];rules:Rule[];id:string;canRule:boolean}){
 const routes=devices.flatMap(d=>Array.from(new Set([...d.advertised_routes,...d.approved_routes]))
   .filter(net=>!d.appliance_routes||d.appliance_routes[net]===""||d.appliance_routes[net]===id)
   .map(net=>({d,net})));
 return <>
  <section className="sec-box net-config">
   <div className="sec-line"><h2>Routing and gateways</h2><a href={"/settings?tab=routing&network="+id}>Manage network routes →</a><a href="/topology">Live topology →</a></div>
   <p className="muted">This network inherits appliance-wide routes. Routes assigned to another network are excluded. Only approved advertisements with an active access rule carry traffic. An exit route also needs explicit client selection.</p>
   <div className="sec-scroll"><table><thead><tr><th>Destination</th><th>Gateway</th><th>Advertisement</th><th>Approval</th><th>Network rules</th><th/></tr></thead>
   <tbody>
    {config.pool&&<tr><td>{config.pool}</td><td>Direct adapter</td><td>Connected</td><td>Membership</td><td>{rules.filter(r=>r.enabled&&r.dst.includes("network:"+id)).length}</td><td><a href={"/firewall-rules?tab=reach&src=network:"+id+"&dst=network:"+id}>Inspect</a></td></tr>}
    {routes.map(({d,net})=><tr key={d.id+net}><td>{net}{net==="0.0.0.0/0"&&" · Exit"}{d.appliance_routes&&<small className="muted">{d.appliance_routes[net]?" · This network":" · Inherited"}</small>}</td>
      <td><a href={"/devices?device="+d.id+"&tab=settings"}>{d.name}</a></td><td>{!d.advertised_routes.includes(net)?"Withdrawn":d.online?"Online":"Offline"}</td>
      <td>{d.approved_routes.includes(net)?"Approved":"Pending"}</td><td>{rules.filter(r=>r.enabled&&r.src.includes("network:"+id)&&r.dst.includes("net:"+net)).length} exact matches</td>
      <td>{canRule&&<a href={"/firewall-rules?network="+id+"&route="+encodeURIComponent(net)}>Create policy</a>}</td>
    </tr>)}
   </tbody></table></div>
   {!routes.length&&<p className="empty">No advertised routes. Configure a dedicated appliance interface or an external subnet gateway first.</p>}
  </section>
  <section className="sec-box net-config"><h2>Relay candidates</h2>
   <p className="muted">Agents probe trusted relays and prefer a responsive, low-latency path when direct communication is unavailable.</p>
   <div className="row wrap">{config.relays.map(addr=><code className="net-id" key={addr}>{addr}</code>)}</div>
  </section>
 </>
}
