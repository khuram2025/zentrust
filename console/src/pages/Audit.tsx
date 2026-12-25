import { RecordTable } from "../recordTable";
import {Fragment,useEffect,useState} from "react";
import {api,AuditEntry,Device,Rule,User,when} from "../api";
import {Empty,Err,Page,Panel,Toolbar} from "../ui";
import {useParams} from "./security";
import {cameFrom} from "../words";

const groups=[
 ["","All activity"],["access","Access decisions"],["rule,rule_set,object,access_test,posture,network,change","Rule and check changes"],
 ["device","Device events"],["access,device,posture","Health & access"],["user,auth,session","Identity"]
];
// plain words for the controller's event codes; the code itself stays visible as secondary text
const LABELS:Record<string,string>={
 "access.approve":"Access request approved","access.baseline":"Access baseline recorded","access.changed":"Effective access changed",
 "access.deny":"Access request denied","access.end":"Temporary access ended","access.quarantined":"Access cut by quarantine",
 "access.released":"Access restored after quarantine","access.request":"Access requested",
 "appliance.backup.download":"Backup downloaded","appliance.request":"Appliance action requested",
 "appliance.access.request":"Local access change requested","appliance.access.testing":"Local access rules being tested",
 "appliance.access.confirmed":"Local access rules saved","appliance.access.reverted":"Local access test reverted",
 "appliance.access.expired":"Local access test expired","appliance.access.refused":"Local access change refused",
 "change.approve":"Pending change approved","change.cancel":"Pending change cancelled","change.failed":"Pending change failed",
 "change.reject":"Pending change rejected","change.request":"Change submitted for approval","controller.restore":"Controller restored from backup",
 "device.access":"Device access renewed or its end lifted","device.access_all":"Devices given an end to their access",
 "device.client_version":"Client version reported","device.delete":"Device removed","device.enrol":"Device enrolled",
 "device.enrol_refused":"Enrollment refused","device.posture":"Health report received","device.quarantine":"Device quarantined",
 "device.recheck":"Health recheck requested","device.path_test":"Connection test between two devices","device.rechecked":"Health rechecked","device.release":"Device released from quarantine",
 "device.routes_advertised":"Routes advertised","device.routes_approved":"Route approval changed","device.signals":"Device signals reported",
 "device.update":"Device updated","group.create":"Group created","group.delete":"Group deleted","ldap.sync":"Directory synced",
 "lock.sign_device":"Device signed for network lock","lock.update":"Network lock changed",
 "network.approve":"Network member approved","network.auto_approve":"Network member approved automatically",
 "network.configure":"Network settings changed","network.create":"Network created","network.delete":"Network deleted",
 "network.detach":"Device left network","network.dns":"Network DNS changed","network.invite":"Network invitation created",
 "network.invites_revoked":"Network invitations cancelled","network.path_policy":"Path policy changed","network.request":"Device asked to join a network",
 "network.update":"Network updated","firewall.network_default":"Access between members changed","firewall.settings":"Flow log settings changed",
 "health.changed":"Health status changed","health.network_clear":"Network health requirement removed","health.network_set":"Network health requirement set",
 "health.profile_create":"Health profile created","health.profile_delete":"Health profile deleted","health.profile_update":"Health profile changed",
 "route.approve":"Route approved","route.reject":"Route declined","route.settings":"Route settings changed",
 "route.auto_approve":"Route approved automatically","route.auto_approval_add":"Automatic route approval added","route.auto_approval_remove":"Automatic route approval removed",
 "route.check_failed":"Route target stopped answering","route.check_recovered":"Route target answers again",
 "ldap.group.members":"Group members synced","ldap.group.update":"Group synced","ldap.user.update":"User synced",
 "webauthn.create":"Passkey registration checked","webauthn.get":"Passkey sign-in checked","node.log":"Client log entry",
 "posture.create":"Health check created","posture.delete":"Health check deleted","posture.update":"Health check changed",
 "rule.create":"Firewall rule created","rule.delete":"Firewall rule deleted","rule.update":"Firewall rule changed",
 "rule_set.publish":"Rule set published","rule_set.restore":"Rule set put back","object.save":"Object saved","object.delete":"Object deleted",
 "access_test.save":"Access test saved","access_test.delete":"Access test deleted",
 "scim.group.create":"Group created by SCIM","scim.group.delete":"Group deleted by SCIM","scim.group.replace":"Group replaced by SCIM",
 "scim.group.update":"Group changed by SCIM","scim.user.create":"User created by SCIM","scim.user.delete":"User deleted by SCIM",
 "scim.user.update":"User changed by SCIM","session.mfa":"Second factor verified","session.passkey_refused":"Passkey sign-in refused",
 "session.sso_refused":"Single sign-on refused","session.start":"Signed in","settings.console_mfa":"Console MFA setting changed",
 "settings.min_password_length":"Minimum password length changed","settings.update":"Settings changed","settings.notices":"Notification settings changed",
 "setup_key.create":"Setup key created","setup_key.revoke":"Setup key revoked","token.create":"API token created","token.revoke":"API token revoked",
 "update.add":"Client update added","update.offer":"Client update offered","update.portal.request":"Device update requested",
 "update.portal.result":"Device update result","update.withdraw":"Client update withdrawn","user.create":"User created","user.delete":"User deleted","user.locked":"User locked out",
 "user.passkey_added":"Passkey added","user.passkey_removed":"Passkey removed","user.password_changed":"Password changed",
 "user.password_set":"Password set","user.reset_mfa":"Authenticator reset","user.reset_password":"Password reset",
 "user.sso_linked":"Single sign-on linked","user.totp_enabled":"Authenticator enabled","user.update":"User changed",
};
/** What an event is about: its target's name, or the name the event itself gives something since removed. */
function subject(e:AuditEntry,names:Names){
 const d=(e.detail??{}) as {device?:unknown;name?:unknown};
 if(typeof d.device==="string"&&d.device)return names(d.device);
 const target=names(e.target||"—");
 return target.endsWith("…")&&typeof d.name==="string"&&d.name?d.name:target;
}
const label=(code:string)=>LABELS[code]??(code.charAt(0).toUpperCase()+code.slice(1)).replace(/[._]/g," ");
const clip=(s:string)=>s.length>160?s.slice(0,159)+"…":s;
const words=(key:string)=>(key.charAt(0).toUpperCase()+key.slice(1)).replace(/_/g," ");

/** Names for the ids an event mentions, from lists the console already loads elsewhere. */
type Names=(id:string)=>string;
function useNames():Names{
 const [known,setKnown]=useState<Map<string,string>>(new Map());
 useEffect(()=>{
   let live=true;
   // a role without access to one list still gets names from the others
   const list=<T,>(path:string)=>api.get<T[]>(path).catch(()=>[] as T[]);
   type Named={id:string;name:string};
   Promise.all([list<Device>("/devices"),list<User>("/users"),list<Named>("/networks"),list<Rule>("/rules"),
     list<Named>("/health-profiles"),list<Named>("/setup-keys"),list<Named>("/tokens"),
     list<Named>("/policy-objects"),list<Named>("/access-tests")])
     .then(([devices,users,networks,rules,...others])=>{
       if(!live)return;
       setKnown(new Map<string,string>([
         ...devices.map(d=>[d.id,d.name] as [string,string]),...users.map(u=>[u.id,u.display_name||u.username] as [string,string]),
         ...networks.map(n=>[n.id,n.name] as [string,string]),...rules.map(r=>[r.id,r.name] as [string,string]),
         ...others.flat().map(x=>[x.id,x.name] as [string,string]),
       ]));
     });
   return ()=>{live=false};
 },[]);
 return (id:string)=>{
   const at=id.indexOf(":"),kind=id.slice(0,Math.max(0,at));
   if(id==="system")return "System";
   if(id==="*")return "All devices";
   if(id==="global")return "Global rules";
   // the parts of a selector or of "gateway:destination"; other text with a colon stays as it is
   if(["user","device","network","group","tag","net","token","object"].includes(kind)){
     const rest=id.slice(at+1),name=known.get(rest)??short(rest);
     return kind==="net"&&rest==="0.0.0.0/0"?"Internet exit":["device","group","tag","object"].includes(kind)?name+" ("+kind+")":name;
   }
   if(known.has(kind))return known.get(kind)+": "+id.slice(at+1);
   return known.get(id)??short(id);
 };
}
/** An id or hash nothing here names (often of something removed since): its first characters are enough to tell it apart. */
const short=(s:string)=>/^[0-9a-f]{8}-[0-9a-f-]{27}$/i.test(s)||/^[0-9a-f]{40,}$/i.test(s)?s.slice(0,8)+"…":s;
/** Fields that hold a moment, by name. */
const MOMENT=/(_at|_from|_until|^until|^expires)$/;
function value(v:unknown,names:Names,key=""):string{
 if(v==null||v==="")return "—";
 if(Array.isArray(v))return v.length?v.map(x=>value(x,names)).join(", "):"none";
 if(typeof v==="object")return Object.entries(v as Record<string,unknown>).map(([k,x])=>words(k)+": "+value(x,names,k)).join("; ");
 if(typeof v==="boolean")return v?"yes":"no";
 if(typeof v==="number"&&v>1e9&&MOMENT.test(key))return when(v);
 if(key==="from"&&typeof v==="string")return names(cameFrom(v));
 return typeof v==="string"?names(v):String(v);
}
function details(e:AuditEntry,names:Names){
 const d=e.detail as Record<string,unknown>|null;
 if(!d||typeof d!=="object")return d==null?"":String(d);
 if(e.action.startsWith("access.")&&("added" in d||"removed" in d||"modified" in d)){
   const changes=["added","removed","modified"].map(k=>Array.isArray(d[k])&&d[k].length?k+" "+value(d[k],names):"");
   return [d.reason, ...changes, d.peer_count!=null&&String(d.peer_count)+" peers"].filter(Boolean).join(" · ");
 }
 if(e.action==="device.posture"&&Array.isArray(d.failed))return d.failed.length?"Failed · "+d.failed.join(", "):"No reported failures";
 if(e.action.startsWith("rule_set.")&&Array.isArray(d.changes)){
   const changes=(d.changes as {name:string;kind:string}[]).map(c=>c.name+" "+c.kind);
   const failing=Array.isArray(d.failing_tests)&&d.failing_tests.length?"although these tests fail: "+d.failing_tests.join(", "):"";
   return [d.note,changes.join(", ")||"no rule differs",failing].filter(Boolean).join(" · ");
 }
 if(d.description)return String(d.description);
 const rows=Object.entries(d);
 return rows.length?rows.map(([k,v])=>words(k)+": "+value(v,names,k)).join(" · "):"—";
}
export default function Audit({scope}:{scope?:string}){
 const {params,change}=useParams();
 const names=useNames();
 const q=params.get("q")||"",category=params.get("category")||"",days=Number(params.get("days"))||0;
 const [events,setEvents]=useState<AuditEntry[]>([]);
 const [error,setError]=useState<string|null>(null);
 const [verified,setVerified]=useState("");
 const [entry,setEntry]=useState<AuditEntry|null>(null);
 const [busy,setBusy]=useState(false);
 const [pages,setPages]=useState<number[]>([]);
 const before=pages[pages.length-1];
 useEffect(()=>{
   let live=true;
   let loading=false;
   setBusy(true);
   const load=async()=>{
    if(loading)return;
    loading=true;
    try{
      const search=new URLSearchParams({search:scope||q,category,limit:"51"});
      if(days)search.set("since",String(Math.floor(Date.now()/1000)-days*86400));
      if(before)search.set("before",String(before));
      const rows=await api.get<AuditEntry[]>("/audit?"+search);
      if(live){setEvents(rows);setError(null);}
    }catch(e){if(live)setError((e as Error).message);}
    finally{loading=false;if(live)setBusy(false);}
   };
   const t=setTimeout(load,180),timer=setInterval(()=>{if(!before&&!document.hidden)void load()},10000);
   return ()=>{live=false;clearTimeout(t);clearInterval(timer)};
 },[q,category,days,before,scope]);
 useEffect(()=>{setPages([])},[q,category,days]);
 async function verify(){
  try{
   const r=await api.get<{entries:number;broken_at:number|null}>("/audit/verify");
   setVerified(r.broken_at===null?"Intact · "+r.entries+" entries verified":"Broken chain at "+r.broken_at);
  }catch(e){setError((e as Error).message)}
 }
 return <Page title="Activity" actions={<button className="ghost" onClick={verify}>Verify chain</button>}
  panel={entry&&<Panel title={"Event #"+entry.seq} sub={when(entry.at)} onClose={()=>setEntry(null)}>
    <h3>{label(entry.action)}</h3><p className="small muted"><code>{entry.action}</code></p>
    <dl className="facts">
     <dt>Actor</dt><dd title={entry.actor}>{names(entry.actor)}</dd>
     <dt>Target</dt><dd title={entry.target}>{subject(entry,names)}</dd>
     {entry.detail!=null&&typeof entry.detail==="object"&&Object.entries(entry.detail as Record<string,unknown>).map(([k,v])=>
      <Fragment key={k}><dt>{words(k)}</dt><dd>{value(v,names,k)}</dd></Fragment>)}
    </dl>
    <details><summary>Raw record</summary><pre className="code-block">{JSON.stringify(entry.detail,null,2)}</pre></details>
    {entry.action.startsWith("access.")&&<a href={"/devices?device="+entry.target+"&tab=health"}>Health checks</a>}
  </Panel>}>
  <Err msg={error}/>
  {verified&&<p className={verified.startsWith("Intact")?"ok":"error"}>{verified}</p>}
  <div className="stack">
   <Toolbar>
     <input type="search" aria-label="Search activity" placeholder="Device, rule, actor or detail" value={q} onChange={e=>change({q:e.target.value},true)}/>
     <select aria-label="Activity category" value={category} onChange={e=>change({category:e.target.value})}>{groups.map(([id,title])=><option key={id} value={id}>{title}</option>)}</select>
     <select aria-label="Time range" value={days} onChange={e=>change({days:e.target.value})}>
      <option value="0">All time</option><option value="1">24 hours</option><option value="7">7 days</option><option value="30">30 days</option>
     </select>
     <button className="link" onClick={()=>change({category:"",days:"",q:""})}>Clear</button>
   </Toolbar>
   <div className="small muted">Controller events and changes to effective permissions · Select an event for the full record.</div>
   <RecordTable id="events" label="Activity" external filters={["q","days","category"]} empty=""><thead><tr><th>When</th><th>Event</th><th>Actor</th><th>Target</th><th>Details</th></tr></thead>
   <tbody>{events.slice(0,50).filter(e=>!scope||!q||JSON.stringify(e).toLowerCase().includes(q.toLowerCase())).map(e=><tr key={e.seq}>
    <td data-sort={e.at}>{when(e.at)}</td><td><button className="link" title={e.action} onClick={()=>setEntry(e)}>{label(e.action)}</button>
     <div className="small muted"><code>{e.action}</code></div></td>
    <td title={e.actor}>{names(e.actor)}</td>
    <td title={e.target}>{subject(e,names)}</td>
    <td>{clip(details(e,names))}</td></tr>)}</tbody></RecordTable>
    {!events.length&&(busy?<p className="empty">Loading events…</p>:q||category||days?<p className="empty">No events match these filters.</p>:<Empty title="No activity yet">Sign-ins, device enrollment, rule changes and access decisions appear here as they happen.</Empty>)}
    <div className="line">
     <button className="ghost" disabled={busy||!pages.length} onClick={()=>setPages(pages.slice(0,-1))}>Newer</button>
     <span>Page {pages.length+1}</span>
     <button className="ghost" disabled={busy||events.length<=50} onClick={()=>setPages([...pages,events[49].seq])}>Older</button>
    </div>
  </div>
 </Page>;
}
