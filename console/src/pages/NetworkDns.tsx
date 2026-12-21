import { useState } from "react";
import { api } from "../api";
import { Err } from "../ui";

type Rule = {domain:string; server:string};
type Props = {path:string; rules:Record<string,string>; canEdit:boolean; reload:()=>void};

export default function NetworkDns({path,rules,canEdit,reload}:Props) {
  const initial=Object.entries(rules).map(([domain,server])=>({domain,server}));
  const [rows,setRows]=useState<Rule[]>(initial);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState<string|null>(null);
  const dirty=JSON.stringify(initial)!==JSON.stringify(rows);
  function edit(i:number,patch:Partial<Rule>){
    setRows(rows.map((r,n)=>n===i?{...r,...patch}:r));
  }
  return <form className="sec-box" onSubmit={async e=>{
    e.preventDefault();
    if(!dirty || busy || !canEdit)return;
    setBusy(true);setError(null);
    try {
      await api.put(path+"/dns",rows.map(r=>({domain:r.domain.trim(),server:r.server.trim()})));
      reload();
    } catch(e){setError((e as Error).message);}
    finally{setBusy(false);}
  }}>
    <h2>Split DNS</h2>
    <p>Windows Connect 0.0.47 and later sends queries for each listed domain and its subdomains to the specified DNS server while this network is active. Other names keep using the device’s DNS settings.</p>
    <p className="muted">Use a reachable IPv4 address. For private servers, allow both UDP and TCP on port 53 through the appropriate route and firewall rules.</p>
    <Err msg={error}/>
    {!rows.length && <p>{dirty?"Saving will remove all DNS rules for this network.":"No custom DNS rules."}</p>}
    {rows.map((rule,i)=><div className="row wrap" key={i} style={{alignItems:"end",marginBottom:14}}>
      <label>Domain<input value={rule.domain} onChange={e=>edit(i,{domain:e.target.value})} placeholder="corp.example" required maxLength={201} disabled={!canEdit||busy}/></label>
      <label>DNS server<input value={rule.server} onChange={e=>edit(i,{server:e.target.value})} placeholder="10.0.0.53" required maxLength={15} disabled={!canEdit||busy}/></label>
      {canEdit && <button type="button" className="danger" disabled={busy} onClick={()=>setRows(rows.filter((_,n)=>n!==i))}>Remove</button>}
    </div>)}
    {canEdit && <div className="row wrap">
      <button type="button" className="ghost" disabled={busy||rows.length>=16} onClick={()=>setRows([...rows,{domain:"",server:""}])}>Add domain</button>
      <button disabled={busy||!dirty}>{busy?"Saving…":"Save DNS rules"}</button>
      {dirty && <button type="button" className="ghost" disabled={busy} onClick={()=>{setRows(initial);setError(null);}}>Discard changes</button>}
      <span className="small muted" role="status">{dirty?"Unsaved changes":initial.length+" saved rules"}</span>
    </div>}
  </form>;
}
