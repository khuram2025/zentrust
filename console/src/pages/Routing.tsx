import { useParams } from "./security";
import { RecordTable } from "../recordTable";
import RouteEditor from "./RouteEditor";

export interface NetworkReport {
  error?: boolean;
  configured: boolean;
  active: boolean;
  interfaces: { name: string; role: string; up: boolean; mtu: number; addresses: string[] }[];
  routes: { prefix: string; gateway: string; interface: string; protocol: string }[];
  peers: { address: string; interface: string; protocol: string; state: string }[];
}

export default function Routing({net,primary}:{net:NetworkReport; primary:boolean}) {
  const { params, change } = useParams();
  const view = Math.max(0, ["interfaces", "neighbors", "routes"].indexOf(params.get("transit") ?? ""));
  const setView = (v: number) => change({ transit: ["", "neighbors", "routes"][v] });
  if (net.error) return <p role="alert">Network data unavailable. Check the appliance health service.</p>;
  const ready = net.active && net.peers.every(p => ["Established","Full"].includes(p.state));
  const views = ["Interfaces", "Neighbors", "Routes"];
  const cols = [
    ["Interface","Role","IPv4 address","MTU","Link"],
    ["Protocol","Peer address","Interface","Authentication","Session"],
    ["Destination","Next hop","Interface","Source"]
  ];
  return <div className="stack">
    <div className="line">
      <h2>Interfaces &amp; routing</h2>
      {net.configured && <span className={primary === net.active && (!primary || ready) ? "badge approved" : "badge pending"}>
        {primary ? (ready ? "Routing active" : "Check routing") : net.active ? "Unexpected forwarding" : "Standby fenced"}
      </span>}
    </div>
    {net.configured && primary && <RouteEditor/>}
    <div role="group" aria-label="Network data" className="segment">
      {views.map((label,i) => <button key={label} aria-pressed={view === i} onClick={() => setView(i)}>
        {label} <span>{[net.interfaces.length, net.peers.length,net.routes.length][i]}</span>
      </button>)}
    </div>
    <RecordTable id={"transit-"+view} label={views[view]}><thead><tr>{cols[view].map(col=><th key={col}>{col}</th>)}</tr></thead><tbody>
        {view === 0 && net.interfaces.map(n=><tr key={n.name}><td data-label="Interface"><b>{n.name}</b></td><td data-label="Role">{n.role}</td>
          <td data-label="IPv4 address">{n.addresses.join(", ") || "Unassigned"}</td><td data-label="MTU">{n.mtu}</td>
          <td data-label="Link"><span className={n.up ? "badge approved" : undefined}>{n.up ? "Up" : "Down"}</span></td></tr>)}
        {view === 1 && net.peers.map(p=><tr key={p.interface}><td data-label="Protocol"><b>{p.protocol}</b></td><td data-label="Peer address">{p.address}</td>
          <td data-label="Interface">{p.interface}</td><td data-label="Authentication">{p.protocol==="BGP"?"TCP MD5":"HMAC-SHA-256"}</td><td data-label="Session"><span className={["Full","Established"].includes(p.state) ? "badge approved" : "badge pending"}>{p.state}</span></td></tr>)}
        {view === 2 && net.routes.map(r=><tr key={r.interface+r.prefix}><td data-label="Destination"><b>{r.prefix}</b></td>
          <td data-label="Next hop">{r.gateway || "On link"}</td><td data-label="Interface">{r.interface}</td><td data-label="Source">{r.protocol}</td></tr>)}
      </tbody></RecordTable>
    <p>{!net.configured ? "Transit routing is not configured." : !net.active ?
      "Transit interfaces require the active HA role." : "This routing table is isolated from service, management and HA traffic."}</p>
  </div>;
}
