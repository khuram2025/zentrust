import {useEffect,useRef,useState} from "react";
import type {Config,Link,Network,Route,Snapshot} from "./Gateway";

export type Edit = {
  mode:"create"|"edit"|"delete";
  original?:Route;
  draftIndex?:number;
  initial:Route;
  revision:string;
};

function ip(value:string) {
  const octets=value.split(".");
  if(octets.length!==4||octets.some(n=>!/^(0|[1-9]\d{0,2})$/.test(n)||+n>255))return;
  return octets.reduce((v,n)=>v*256+Number(n),0);
}
function subnet(value:string){
  const [host,len,...extra]=value.split("/");
  const addr=ip(host);
  if(addr===undefined||extra.length||!/^(?:[0-9]|[12][0-9]|3[0-2])$/.test(len))return;
  const size=2**(32-Number(len));
  const start=Math.floor(addr/size)*size;
  const prefix=[24,16,8,0].map(shift=>(start>>>shift)&255).join(".")+"/"+len;
  return {addr,start,end:start+size-1,prefix};
}
export function connected(port?:Link){
  return subnet(port?.addresses[0]||"")?.prefix||"";
}

type Props={
  edit:Edit;g:Snapshot;ports:Link[];networks:Network[];busy:boolean;locked:boolean;
  approved:string[];message:string;close:()=>void;
  withdraw:(prefix:string)=>void;
  submit:(cfg:Config,summary:string,network?:string,draftOnly?:boolean)=>void;
};

export default function RouteEditor({edit,g,ports,networks,busy,locked,approved,message,close,withdraw,submit}:Props){
  const el=useRef<HTMLDialogElement>(null);
  useEffect(()=>{const dlg=el.current!;dlg.showModal();return()=>dlg.close()},[]);
  const {original,initial,mode}=edit;
  const offline=edit.draftIndex!==undefined;
  const [draft,set]=useState<Route>({...initial,mode:initial.mode??(original&&!offline?"nat":"routed")});
  const [remote,viaRouter]=useState(!!initial.via||(offline&&initial.prefix!==connected(ports.find(p=>p.name===initial.interface))));
  const [dirty,touch]=useState(false);
  const deleting=mode==="delete";
  const cfg=g.config;
  const port=ports.find(n=>n.name===draft.interface);
  const adopt=port?.role==="Available";
  const lan=subnet(port?.addresses[0]||"");
  const dst=subnet(draft.prefix);
  const cleaned=draft.prefix.replace(/\.{2,}/g,".");
  const correction=subnet(ip(cleaned)!==undefined?cleaned+"/32":cleaned);
  const offlink=!!dst&&!!lan&&(dst.start<lan.start||dst.end>lan.end);
  const via=ip(draft.via);
  const network=networks.find(n=>n.id===draft.network);
  const sourcePool=draft.network?network?.pool:g.overlay;
  const gatewayIp=port?.addresses[0]?.split("/")[0];
  const sourceHint=draft.mode==="nat"
    ?"The firewall sees the gateway address ("+(gatewayIp||"interface IPv4")+"). No client return route is needed."
    :"The firewall sees each client's "+(draft.network?"network":"tunnel")+" IP. On the LAN router, route "+(sourcePool||"the client subnet")+" back via "+(gatewayIp||"this interface's IPv4 address")+". Allow that source in the firewall policy.";
  const target=draft.network?(network?.name||draft.network)+" only":"all current and future networks";
  const needsWithdrawal=!offline&&original&&approved.includes(original.prefix);
  const changed=g.revision!==edit.revision;
  const conflict=cfg.routes.find(r=>{
    const other=subnet(r.prefix);
    return (offline||r.prefix!==original?.prefix)&&dst&&other&&dst.start<=other.end&&other.start<=dst.end;
  });
  const protectedPort=g.interfaces.find(n=>n.primary&&n.addresses.some(a=>{
    const own=subnet(a);
    return own&&dst&&dst.start<=own.end&&own.start<=dst.end;
  }));
  const issue=changed?"Routing changed in another session. Close this form and review the latest routes.":
    deleting?"":!port||!lan?"Choose an enabled interface with an IPv4 address.":
    draft.network&&!network?"Select an existing network.":
    draft.mode==="routed"&&draft.network&&!sourcePool?"Configure a network IPv4 pool or choose NAT.":
    !dst&&correction?"Check the destination. Did you mean "+correction.prefix+"?":
    !dst?"Enter an IPv4 network or host, for example 172.20.8.0/24 or 172.20.8.2/32.":
    dst.addr!==dst.start?"Use the network address "+dst.prefix+".":
    protectedPort?"This overlaps the management LAN on "+protectedPort.name+". Choose a separate destination.":
    conflict?"Overlaps "+conflict.prefix+". Edit the existing route to change its scope.":
    !remote&&offlink?"To publish outside "+lan.prefix+", choose Via router and specify a next hop.":
    !remote&&dst.start===dst.end&&dst.start===lan.addr?"Choose a host other than this interface.":
    remote&&dst.start<=lan.end&&lan.start<=dst.end?"This subnet is on the selected link. Use Directly connected.":
    remote&&!draft.via?"To publish, enter a router address on "+lan.prefix+".":
    remote&&(via===undefined||via<=lan.start||via>=lan.end||via===lan.addr)?"Enter another router address on "+lan.prefix+".":
    "";
  function patch(update:Partial<Route>){touch(true);set({...draft,...update})}
  const title=deleting?(offline?"Delete draft":"Delete route"):offline?"Edit draft":original?"Edit route":"Add route";
  const rest=(cfg.drafts||[]).filter((_,i)=>i!==edit.draftIndex);
  const invalidDraft=changed||!port||!dst||dst.addr!==dst.start||!!draft.network&&!network||remote&&!!draft.via&&via===undefined;
  function storeDraft(){
    if(invalidDraft||locked||busy)return;
    const item:Route={interface:draft.interface,mode:draft.mode,prefix:draft.prefix,via:remote?draft.via:""};
    if(draft.network)item.network=draft.network;
    submit({...cfg,drafts:[...rest,item]},"Save "+item.prefix+" as a draft?",item.network||"",true);
  }
  function apply(){
    if(locked||busy||issue||needsWithdrawal)return;
    if(offline&&deleting){
      submit({...cfg,drafts:rest},"Delete draft "+draft.prefix+"?",undefined,true);
      return;
    }
    const routes=cfg.routes.filter(r=>r.prefix!==original?.prefix);
    if(deleting){
      submit({...cfg,routes},"Delete "+draft.prefix+" from "+target+"? Existing access rules will be retained.");
      return;
    }
    if(!port)return;
    const next:Route={interface:port.name,mode:draft.mode,prefix:draft.prefix,via:remote?draft.via:""};
    if(draft.network)next.network=draft.network;
    const newPorts=adopt?[...cfg.ports,{name:port.name,mac:port.mac,enabled:true,mode:"dhcp" as const,address:""}]:cfg.ports;
    const move=adopt?"Move "+port.name+" to the isolated gateway and replace its current system address and routes?\n\n":"";
    const updated=original&&!offline?cfg.routes.map(r=>r.prefix===original.prefix?next:r):[...routes,next];
    submit({...cfg,ports:newPorts,routes:updated,...(offline?{drafts:rest}:{})},move+(original&&!offline?"Update ":"Publish ")+draft.prefix+" via "+port.name+" for "+target+" in "+(draft.mode==="nat"?"NAT":"routed")+" mode? "+sourceHint+" Check route approval and access rules after saving.",draft.network||"");
  }
  return <dialog ref={el} className="gw-editor" aria-label={title} onCancel={e=>{e.preventDefault();if(!busy)close()}}>
    <form onSubmit={e=>{e.preventDefault();apply()}}>
      <header><div><small>Client routing</small><h2>{title}</h2></div>
        <button type="button" className="ghost" aria-label="Close route editor" disabled={busy} onClick={close}>×</button></header>
      <div className="gw-content">
      {deleting?<><strong>{draft.prefix}</strong><p>{draft.interface} · {draft.via||"Directly connected"} · {target}</p>
        <p>{offline?"This draft has never been published. Live routing will stay unchanged.":"Removing this route stops publication to clients. Access rules stay saved and may apply again if this destination is republished."}</p></>:<>
        <label>Route scope<select value={draft.network||""} onChange={e=>patch({network:e.target.value||undefined})}>
          <option value="">Appliance · All networks</option>
          {draft.network&&!network&&<option value={draft.network} disabled>Missing network</option>}
          {networks.map(n=><option key={n.id} value={n.id}>{n.name} · {n.id}</option>)}
        </select></label>
        <p>Available to {target}, subject to approval and access rules.</p>
        <label>Interface<select required value={draft.interface} onChange={e=>{
          const n=ports.find(p=>p.name===e.target.value);
          patch({interface:e.target.value,prefix:remote?draft.prefix:connected(n),via:""});
        }}>
          {!port&&<option value={draft.interface} disabled>Choose an enabled port</option>}
          {ports.map(n=><option key={n.mac} value={n.name}>{n.name} · {n.addresses[0]}{n.role==="Available"?" · Assign to gateway":""}</option>)}</select></label>
        {adopt&&<p className="gw-assignment">Publishing assigns {port.name} to the isolated gateway and renews DHCP. Its existing system routes will be replaced.</p>}
        <label>Source address<select value={draft.mode} onChange={e=>patch({mode:e.target.value==="nat"?"nat":"routed"})}>
          <option value="routed">Routed · client IP (default)</option>
          <option value="nat">NAT · gateway IP</option>
        </select></label>
        <p className="gw-notice">{sourceHint}</p>
        <div className="gw-tabs" role="group" aria-label="Route type">
          <button type="button" className="ghost" aria-pressed={!remote} onClick={()=>{viaRouter(false);patch({prefix:connected(port),via:""})}}>Directly connected</button>
          <button type="button" className="ghost" aria-pressed={remote} onClick={()=>{if(!remote){viaRouter(true);patch({prefix:draft.prefix===connected(port)?"":draft.prefix})}}}>Via router</button>
        </div>
        <label>Destination subnet or host<input required placeholder="172.20.8.0/24" value={draft.prefix} onChange={e=>patch({prefix:e.target.value.trim()})}/></label>
        {!dst&&correction&&<button className="ghost" type="button" onClick={()=>{
          patch({prefix:correction.prefix});
          if(lan&&(correction.start<lan.start||correction.end>lan.end))viaRouter(true);
        }}>Use {correction.prefix}</button>}
        {remote?<label>Next hop<input required placeholder="Router IPv4 address" value={draft.via} onChange={e=>patch({via:e.target.value.trim()})}/></label>:
          <p>Use {connected(port)||"the connected LAN"} or a smaller subnet within it.</p>}
        {remote&&port&&lan&&<p>Use the IP of a router on {lan.prefix} that can reach this destination. The appliance’s own IP and the remote host are not next hops.</p>}
        {dst&&dst.start!==dst.addr&&<button className="ghost" type="button" onClick={()=>patch({prefix:dst.prefix})}>Use {dst.prefix}</button>}
        {original&&!offline&&<p>Changes replace the selected route. Check the existing access rules before approving the updated destination.</p>}
      </>}
      {needsWithdrawal&&<div className="gw-assignment"><p>Withdraw approval for {original.prefix} before {deleting?"deleting":"saving changes"}. This interrupts routed traffic.</p>
        <button type="button" className="ghost" disabled={locked||changed} onClick={()=>withdraw(original.prefix)}>Withdraw approval</button></div>}
      {!deleting&&(!original||offline)&&<p>Drafts stay on this appliance and do not affect clients. A next hop is optional for a draft.</p>}
      {issue&&(dirty||changed||!!draft.prefix||!port)&&<div className={issue.startsWith("To publish")?"gw-notice":"gw-invalid"} role="alert">{issue}</div>}
      {(busy||message)&&<div role="status" className="gw-notice">{busy?"Applying changes…":message}</div>}
      </div>
      <footer><button type="button" className="ghost" disabled={busy} onClick={close}>Cancel</button>
        {!deleting&&(!original||offline)&&<button type="button" className={issue&&!invalidDraft?"":"ghost"} disabled={locked||invalidDraft} onClick={storeDraft}>{offline?"Save draft":"Save as draft"}</button>}
        <button className={deleting?"danger":issue?"ghost":""} disabled={locked||!!issue||!!needsWithdrawal}>{deleting?"Confirm delete":offline?"Publish route":original?"Save changes":"Save route"}</button></footer>
    </form>
  </dialog>;
}
