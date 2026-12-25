import { RecordTable } from "../recordTable";
// The firewall's own views: why a connection is allowed or blocked, the flow log and its settings, and the
// caveat every count carries (counts come only from devices that report connections).
import { useState } from "react";
import {
  api, Device, Explanation, FirewallHits, FirewallSettings, Flow, minutesText, Rule, Unmet, when,
} from "../api";
import { act, Badge, Empty, Err, Page, Toolbar, useLoad } from "../ui";
import { osName } from "./Conditions";
import type { TestDraft } from "./AccessTests";
import { useParams } from "./security";
import { ago, DECIDED_BY, HEALTH } from "../words";

type Net = { id: string; name: string };

/** What every hit count and the flow log rest on, as the controller reports it. */
export function FirewallCaveat({ hits }: { hits: FirewallHits | null | undefined }) {
  if (!hits) return null;
  return (
    <p className="caveat" role="note">
      {hits.reporting_devices
        ? <>Counts come only from the {hits.reporting_devices} {hits.reporting_devices === 1 ? "device that reports" : "devices that report"} connections</>
        : <>No device reports connections yet, so counts stay at zero</>}
      {" "}· {hits.lost.toLocaleString()} reports lost · {hits.rate_limited.toLocaleString()} rows rate-limited.
    </p>
  );
}

export function hitText(hits: number | undefined, last: number | null | undefined) {
  if (!hits) return <span className="muted">0</span>;
  return <span title={last ? "Last " + when(last) : undefined}>{hits.toLocaleString()}{last && <small className="muted inline"> · {ago(last)}</small>}</span>;
}

const ACTION: Record<string, [string, string]> = {
  allow: ["approved", "Allow"], deny: ["revoked", "Deny"], isolate: ["revoked", "Isolate"],
};
export const actionBadge = (a: string) => <Badge kind={ACTION[a]?.[0] ?? ""}>{ACTION[a]?.[1] ?? a}</Badge>;

const EFFECT: Record<string, string> = {
  allows: "allows it", denies: "denies it", isolates: "isolates the two devices", not_applied: "does not apply",
};

/** A condition a device does not meet, in words. */
export function unmetText(u: Unmet, net: (id: string) => string): string {
  const x = u as Record<string, unknown>;
  switch (u.condition) {
    case "inactive": return "the device is not approved, or is revoked";
    case "quarantined": return "the device is quarantined and this is not a remediation rule";
    case "other_user": return "it is a request or MFA grant for another user";
    case "not_member": return "the device is not an approved member of " + net(String(x.network));
    case "network_limited": return "the device's health limits it in " + net(String(x.network));
    case "posture": return "the device fails " + (x.missing as string[]).join(", ");
    case "health": {
      const req = HEALTH[x.required as keyof typeof HEALTH]?.[1] ?? String(x.required);
      const act = x.actual ? HEALTH[x.actual as keyof typeof HEALTH]?.[1] ?? String(x.actual) : "no health status";
      return "the rule needs " + req + (x.network ? " in " + net(String(x.network)) : "") + "; the device has " + act;
    }
    case "os": return "the rule is for " + (x.allowed as string[]).map(osName).join(", ") + "; the device runs " + (x.actual ? osName(String(x.actual)) : "an unknown system");
    case "client": return "the rule needs client " + x.required + " or later; the device has " + (x.actual || "an unknown version");
    case "checked_in": return "the device must have checked in within " + minutesText(x.within_minutes as number) + "; "
      + (x.silent_secs == null ? "it never has" : "it last did " + minutesText(Math.max(1, Math.round((x.silent_secs as number) / 60))) + " ago");
    case "any_of": return "the device meets none of these: " + (x.of as Unmet[]).map((o) => unmetText(o, net)).join("; ");
    default: return u.condition.replace(/_/g, " ");
  }
}

/** Can A reach B on this service, and which rule decided. */
export function Explain({ save }: { save?: (t: TestDraft) => void }) {
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const nets = useLoad(() => api.get<Net[]>("/networks"));
  const [src, setSrc] = useState("");
  const [dst, setDst] = useState("");
  const [ip, setIp] = useState("");
  const [proto, setProto] = useState("tcp");
  const [port, setPort] = useState("443");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<Explanation | null>(null);
  // the connection the answer is about, whatever the form says by now
  const [asked, about] = useState<Pick<TestDraft, "src" | "dst" | "proto" | "port"> | null>(null);
  const usable = (devices.data ?? []).filter((d) => d.state !== "pending");
  const name = (id: string | null | undefined) => (id && devices.data?.find((d) => d.id === id)?.name) || id || "";
  const net = (id: string) => nets.data?.find((n) => n.id === id)?.name ?? id;
  const ported = proto === "tcp" || proto === "udp";
  const problem = !src ? "Choose the device that opens the connection." : !dst && !ip.trim() ? "Choose a destination device or enter an address."
    : ported && !/^\d{1,5}$/.test(port.trim()) ? "Enter a port." : "";
  async function ask() {
    setBusy(true);
    setErr(null);
    try {
      setResult(await api.post<Explanation>("/firewall/explain", {
        src, ...(dst ? { dst } : { dst_ip: ip.trim() }), proto, ...(ported ? { port: Number(port) } : {}),
      }));
      about({ src: "device:" + src, dst: dst ? "device:" + dst : "net:" + ip.trim() + "/32", proto, port: ported ? Number(port) : null });
    } catch (e) {
      setErr((e as Error).message);
      setResult(null);
    } finally {
      setBusy(false);
    }
  }
  const held = result?.steps.find((s) => s.effect === "quarantined");
  const rules = result?.steps.filter((s) => s.effect !== "quarantined") ?? [];
  const decider = rules.find((s) => s.rule === result?.decision.rule);
  return (
    <Page title="Explain a connection" description="Whether one device can open a connection to another, which rule decides, and any condition it does not meet.">
      <form className="inline-form" aria-label="Explain a connection" onSubmit={(e) => { e.preventDefault(); if (!problem && !busy) ask(); }}>
        <label>From<select aria-label="From device" value={src} onChange={(e) => setSrc(e.target.value)}>
          <option value="">Choose a device</option>
          {usable.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
        </select></label>
        <label>To<select aria-label="To device" value={dst} onChange={(e) => setDst(e.target.value)}>
          <option value="">An address…</option>
          {usable.filter((d) => d.id !== src).map((d) => <option key={d.id} value={d.id}>{d.name} · {d.ip}</option>)}
        </select></label>
        {!dst && <label>Address<input aria-label="To address" placeholder="10.20.0.5" value={ip} onChange={(e) => setIp(e.target.value)} /></label>}
        <label>Protocol<select aria-label="Protocol" value={proto} onChange={(e) => setProto(e.target.value)}>
          <option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP (ping)</option>
        </select></label>
        {ported && <label>Port<input aria-label="Port" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} /></label>}
        <button disabled={!!problem || busy}>Explain</button>
        {problem && <small className="muted" aria-live="polite">{problem}</small>}
      </form>
      <Err msg={err || devices.error} />
      {result && (
        <div className="card" aria-label="Explanation">
          <div className="verdict">
            <Badge kind={result.allowed ? "approved" : "revoked"}>{result.allowed ? "Allowed" : "Blocked"}</Badge>
            <span>{decider ? decider.name : DECIDED_BY[result.decided_by] ?? result.decided_by}</span>
            {save && asked && <button type="button" className="ghost" onClick={() => save({
              ...asked, expect: result.allowed ? "allowed" : "blocked",
              name: (name(src) + " to " + (result.dst_device ? name(result.dst_device) : result.dst_ip)).slice(0, 64),
            })}>Save as test</button>}
          </div>
          <p className="muted">
            {name(src)} to {result.dst_device ? name(result.dst_device) : result.dst_ip}
            {result.gateway && <> through gateway {name(result.gateway)}</>}
            {result.quarantine && !held && <> · the source is quarantined: {result.quarantine}</>}
          </p>
          {/* the source's quarantine is not a rule: a notice with its reason, whatever decided */}
          {held && <p className="caveat quarantine-note" role="note"><strong>Quarantine</strong>: {held.reason || name(src) + " is quarantined"}. Only remediation rules apply to a quarantined source.</p>}
          {rules.length ? (
            <ol className="steps">{rules.map((s, i) => (
              <li key={s.rule + i}>
                <strong>{s.name}</strong> {actionBadge(s.action)} <span className="muted">{s.network ? net(s.network) : "Global"}</span>
                {" "}{EFFECT[s.effect] ?? s.effect}
                {s.unmet && <>: {unmetText(s.unmet, net)}</>}
                {s.reason && !s.unmet && <span className="muted"> ({s.reason})</span>}
                {s.log && <span className="muted"> · logged</span>}
              </li>
            ))}</ol>
          ) : <p className="muted">No rule names these two. Everything no rule allows is blocked.</p>}
        </div>
      )}
    </Page>
  );
}

const SINCE: [string, string, number][] = [["", "Any time", 0], ["1h", "Last hour", 3600], ["24h", "Last 24 hours", 86400], ["7d", "Last 7 days", 604800]];
const PAGE = 50;

/** Monitor, Flow log: connections devices reported, with what decided them. */
export function FlowLog({ canEdit }: { canEdit: boolean }) {
  const { params, change } = useParams();
  const f = { network: params.get("network") ?? "", device: params.get("device") ?? "", action: params.get("action") ?? "", since: params.get("since") ?? "" };
  const [cursors, setCursors] = useState<number[]>([]);
  const before = cursors[cursors.length - 1];
  const query = new URLSearchParams();
  if (f.network) query.set("network", f.network);
  if (f.device) query.set("device", f.device);
  if (f.action) query.set("action", f.action);
  const span = SINCE.find(([k]) => k === f.since)?.[2];
  // the start of a time filter is fixed when the filter is chosen, so paging stays on the same window
  const [from] = useState(() => Math.floor(Date.now() / 1000));
  if (span) query.set("from", String(from - span));
  query.set("limit", String(PAGE));
  if (before) query.set("before", String(before));
  const flows = useLoad(() => api.get<{ flows: Flow[]; next: number | null }>("/firewall/flows?" + query), [query.toString()]);
  const hits = useLoad(() => api.get<FirewallHits>("/firewall/hits"));
  const settings = useLoad(() => api.get<FirewallSettings>("/firewall/settings"));
  const [err, setErr] = useState<string | null>(null);
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const nets = useLoad(() => api.get<Net[]>("/networks"));
  const rules = useLoad(() => api.get<Rule[]>("/rules"));
  const name = (id: string | null, ip: string) => (id && devices.data?.find((d) => d.id === id)?.name) || ip;
  const net = (id: string | null) => (id ? nets.data?.find((n) => n.id === id)?.name ?? id : "Global");
  const ruleName = (id: string | null) => (id && (rules.data?.find((r) => r.id === id)?.name ?? hits.data?.rules.find((r) => r.rule_id === id)?.name)) || null;
  const filter = (patch: Partial<typeof f>) => { setCursors([]); change(patch as Record<string, string>, true); };
  const filtered = !!(f.network || f.device || f.action || f.since);
  return (
    <Page title="Flow log" description="Connections devices reported, newest first, with the rule or default that decided each."
      actions={<button className="ghost" onClick={() => { flows.reload(); hits.reload(); }}>Refresh</button>}>
      <Toolbar>
        <select aria-label="Filter network" value={f.network} onChange={(e) => filter({ network: e.target.value })}>
          <option value="">All networks</option>
          {nets.data?.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}
        </select>
        <select aria-label="Filter device" value={f.device} onChange={(e) => filter({ device: e.target.value })}>
          <option value="">All devices</option>
          {devices.data?.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
        </select>
        <select aria-label="Filter action" value={f.action} onChange={(e) => filter({ action: e.target.value })}>
          <option value="">Allowed and denied</option><option value="allow">Allowed</option><option value="deny">Denied</option>
        </select>
        <select aria-label="Filter time" value={f.since} onChange={(e) => filter({ since: e.target.value })}>
          {SINCE.map(([k, label]) => <option key={k} value={k}>{label}</option>)}
        </select>
        {filtered && <button className="ghost" onClick={() => filter({ network: "", device: "", action: "", since: "" })}>Clear filters</button>}
      </Toolbar>
      <FirewallCaveat hits={hits.data} />
      <Err msg={flows.error || hits.error || err} />
      {f.action === "deny" && settings.data && !settings.data.log_default_denies && <p className="note warn" role="status">
        Connections that no rule allowed are counted but not logged, so they are missing here.{" "}
        {canEdit && <button className="ghost" onClick={() => act(setErr, settings.reload)(() => api.put("/firewall/settings", { ...settings.data!, log_default_denies: true }))}>Log them from now on</button>}
      </p>}
      {flows.data && (flows.data.flows.length ? <>
        <RecordTable id="flows" label="Flows on this page">
          <thead><tr><th>When</th><th>From</th><th>To</th><th>Service</th><th>Action</th><th>Decided by</th><th>Network</th><th className="num">Count</th></tr></thead>
          <tbody>{flows.data.flows.map((x) => (
            <tr key={x.id}>
              <td data-sort={x.at} title={x.count > 1 ? "First " + when(x.first_at) + ", last " + when(x.at) : when(x.at)}>{ago(x.at)}</td>
              <td>{name(x.src_device, x.src_ip)}</td>
              <td>{name(x.dst_device, x.dst_ip)}</td>
              <td>{x.proto.toUpperCase()}{x.port != null && " " + x.port}</td>
              <td data-sort={x.action}>{actionBadge(x.action)}</td>
              <td>{ruleName(x.rule_id) ?? DECIDED_BY[x.decided_by] ?? x.decided_by}</td>
              <td>{net(x.network_id)}</td>
              <td className="num">{x.count}</td>
            </tr>
          ))}</tbody>
        </RecordTable>
        <div className="row">
          <button className="ghost" disabled={!cursors.length} onClick={() => setCursors(cursors.slice(0, -1))}>Newer</button>
          <button className="ghost" disabled={!flows.data.next} onClick={() => flows.data?.next && setCursors([...cursors, flows.data.next])}>Older</button>
          <span className="muted small">Page {cursors.length + 1}</span>
        </div>
      </> : (
        <Empty title={filtered ? "No connections match these filters" : "No connections logged yet"}
          action={filtered && <button className="ghost" onClick={() => filter({ network: "", device: "", action: "", since: "" })}>Clear filters</button>}>
          The flow log holds connections decided by rules with Log on{" "}and, when set in System, Advanced, connections no rule allowed.
          It fills as devices report.
        </Empty>
      ))}
      <p className="caveat">What devices report and how long it is kept: <a href="/system?tab=advanced&section=flows">System, Advanced</a>.</p>
    </Page>
  );
}

/** System, Advanced: what devices report about their connections and how much of it is kept. */
export function FlowSettings({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<FirewallSettings>("/firewall/settings"));
  const [s, set] = useState<FirewallSettings | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [ok, say] = useState(false);
  const v = s ?? data;
  const num = (k: keyof FirewallSettings) => (e: { target: { value: string } }) => { say(false); set({ ...v!, [k]: Number(e.target.value) }); };
  const run = act(setErr, () => { say(true); set(null); reload(); });
  return (
    <section className="card" aria-label="Flow reporting settings">
      <h2>Flow reporting settings</h2>
      <Err msg={error || err} />
      {v && <form className="settings" onSubmit={(e) => { e.preventDefault(); if (s) run(() => api.put("/firewall/settings", s)); }}>
        <label className="check"><input type="checkbox" disabled={!canEdit} checked={v.reporting} onChange={(e) => { say(false); set({ ...v, reporting: e.target.checked }); }} />
          Ask devices to report connections (counts and the flow log need this)</label>
        <label className="check"><input type="checkbox" disabled={!canEdit} checked={v.log_default_denies} onChange={(e) => { say(false); set({ ...v, log_default_denies: e.target.checked }); }} />
          Also log connections no rule allowed</label>
        <div className="grid2">
          <label>Report every (seconds)<input type="number" min={10} max={3600} disabled={!canEdit} value={v.report_interval_secs} onChange={num("report_interval_secs")} /></label>
          <label>Keep the log (days)<input type="number" min={1} max={90} disabled={!canEdit} value={v.flow_log_days} onChange={num("flow_log_days")} /></label>
          <label>Most rows kept<input type="number" min={1000} max={5000000} disabled={!canEdit} value={v.flow_log_max_rows} onChange={num("flow_log_max_rows")} /></label>
          <label>Most rows one device adds a minute<input type="number" min={10} max={10000} disabled={!canEdit} value={v.device_rows_per_minute} onChange={num("device_rows_per_minute")} /></label>
        </div>
        {canEdit && <div className="row"><button disabled={!s}>Save flow settings</button>{ok && <span className="ok" role="status">Saved.</span>}</div>}
      </form>}
    </section>
  );
}
