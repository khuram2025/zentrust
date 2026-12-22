import { DraftPreview } from "./DraftPreview";
import { RuleEnd } from "../attention";
import { useEffect, useState } from "react";
import { api, Day, DAYS, FirewallHits, minutesText, NetworkFirewall, PostureCheck, Rule, RuleAction, RuleBody, Window, when } from "../api";
import { Search, Badge, confirmAction, Empty, Err, isPending, Page, PendingNote, splitList, Toolbar, useLoad } from "../ui";
import { actionBadge, FirewallCaveat, hitText } from "./Firewall";
import { useLive } from "../live";
import { HEALTH } from "../words";

import { Icon } from "../icons";
import { useParams } from "./security";
import {
  Chips,
  ObjectField,
  Objects,
  Services,
  coversRoute,
  exitNet,
  serviceName,
  useObjects,
  validNet,
} from "./PolicyObjects";

type Draft = {
  name: string;
  src: string;
  dst: string;
  ports: string;
  enabled: boolean;
  position: number;
  action: RuleAction;
  /** The network whose rule set holds the rule; null for the global rules. */
  network: string | null;
  log: boolean;
  minHealth: "" | "healthy" | "at_risk";
  scheduled: boolean;
  tz: string;
  windows: Window[];
  from: string;
  until: string;
  posture: string[];
  remediation: boolean;
  requestable: boolean;
  maxMinutes: number;
  mfaFresh: boolean;
  mfaHours: number;
};

const localTz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";

const empty: Draft = {
  name: "",
  src: "",
  dst: "",
  ports: "",
  enabled: true,
  position: 0,
  action: "allow",
  network: null,
  log: false,
  minHealth: "",
  scheduled: false,
  tz: localTz,
  windows: [{ days: ["sun", "mon", "tue", "wed", "thu"], start: "08:00", end: "17:00" }],
  from: "",
  until: "",
  posture: [],
  remediation: false,
  requestable: false,
  maxMinutes: 60,
  mfaFresh: false,
  mfaHours: 8,
};

// <input type="datetime-local"> works in the browser's own time zone
function toLocalInput(t: number | null): string {
  if (!t) return "";
  const d = new Date(t * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

function fromLocalInput(s: string): number | null {
  if (!s) return null;
  const t = new Date(s).getTime();
  return Number.isNaN(t) ? null : Math.floor(t / 1000);
}

function toBody(d: Draft): RuleBody {
  // conditions belong to allow rules; deny and isolation rules take none
  const allow = d.action === "allow";
  return {
    name: d.name,
    enabled: d.enabled,
    position: d.position,
    src: splitList(d.src),
    dst: splitList(d.dst).map((v) => (/^\d+[.\d]*\/\d+$/.test(v) ? "net:" + v : v)),
    ports: d.action === "isolate" ? ["any"] : splitList(d.ports),
    action: d.action,
    network: d.network,
    log: d.log,
    min_health: allow && d.network && d.minHealth ? d.minHealth : null,
    schedule: d.scheduled ? { tz: d.tz, windows: d.windows } : null,
    valid_from: fromLocalInput(d.from),
    valid_until: fromLocalInput(d.until),
    require_posture: allow ? d.posture : [],
    remediation: allow ? d.remediation : false,
    requestable: allow ? d.requestable : false,
    max_request_minutes: d.maxMinutes,
    mfa_max_age_minutes: allow && d.mfaFresh ? Math.round(d.mfaHours * 60) : null,
  };
}

function toDraft(r: Rule): Draft {
  return {
    name: r.name,
    src: r.src.join(", "),
    dst: r.dst.join(", "),
    ports: r.ports.join(", "),
    enabled: r.enabled,
    position: r.position,
    action: r.action,
    network: r.network ?? null,
    log: !!r.log,
    minHealth: r.min_health ?? "",
    scheduled: !!r.schedule,
    tz: r.schedule?.tz ?? localTz,
    windows: r.schedule?.windows ?? empty.windows,
    from: toLocalInput(r.valid_from),
    until: toLocalInput(r.valid_until),
    posture: r.require_posture,
    remediation: r.remediation,
    requestable: r.requestable,
    maxMinutes: r.max_request_minutes,
    mfaFresh: r.mfa_max_age_minutes != null,
    mfaHours: r.mfa_max_age_minutes != null ? r.mfa_max_age_minutes / 60 : 8,
  };
}

const STATUS: Record<Rule["status"], [string, string]> = {
  active: ["approved", "active"],
  requestable: ["sel", "on request"],
  off_schedule: ["pending", "outside its hours"],
  not_started: ["pending", "not started"],
  ended: ["revoked", "ended"],
  disabled: ["revoked", "off"],
};

function describeSchedule(r: Rule): string {
  if (!r.schedule) return "";
  return r.schedule.windows.map((w) => `${w.days.join(" ")} ${w.start}–${w.end}`).join("; ") + ` (${r.schedule.tz})`;
}

function fromLink(params: URLSearchParams): Draft | null {
  const from = params.get("from"),
    to = params.get("to");
  const valid = /^(network:[0-9a-f]{16}|device:[0-9a-f-]{36})$/;
  const network = "network:" + params.get("network"),
    device = "device:" + params.get("device");
  const src = valid.test(network) ? network : valid.test(device) ? device : "";
  const check = params.get("check"),
    route = params.get("route");
  if (from && to && valid.test(from) && valid.test(to)) return { ...empty, src: from, dst: to };
  if (!from && to && valid.test(to)) return { ...empty, dst: to };
  if (route && validNet(route)) return { ...empty, src, dst: "net:" + route };
  if (src && check && /^[\w.-]{1,64}$/.test(check)) return { ...empty, src, posture: [check] };
  if (valid.test(network)) return { ...empty, src, dst: network };
  return params.get("new") === "1" ? empty : null;
}

function policyPath(dst: string[]) {
  const nets = dst.filter((x) => x.startsWith("net:"));
  if (!nets.length) return "Mesh";
  if (nets.length !== dst.length || (nets.includes(exitNet) && nets.length > 1)) return "Mixed";
  return nets.includes(exitNet) ? "Internet exit" : "Subnet";
}

/**
 * Firewall rules: the global rules, or one network's rule set (`network`, or the rule set chosen on the
 * page) with its "members can reach each other" default. Hit counts come from devices that report.
 */
export default function Rules({ canEdit, network }: { canEdit: boolean; network?: string }) {
  // the fields a network's default rule leaves out
  const BUILTIN = { require_posture: [], schedule: null, valid_from: null, valid_until: null, remediation: false, requestable: false, max_request_minutes: 60, mfa_max_age_minutes: null, position: 0 };
  const objects = useObjects();
  const checks = useLoad(() => api.get<PostureCheck[]>("/posture-checks"));
  const { params, change } = useParams();
  const [err, setErr] = useState<string | null>(null);
  const [notice, say] = useState("");
  const [pending, setPending] = useState(false);
  const [saving, save] = useState(false);
  const [q, query] = useState("");
  const [status, filter] = useState("");
  const [path, via] = useState("");
  // on the Policy page the rule set is in the address (`set`), so a link can open a network's rules
  const scope = network || params.get("set") || "";
  const set = useLoad(
    () => (scope ? api.get<NetworkFirewall>("/networks/" + scope + "/firewall") : api.get<{ rules: Rule[] }>("/firewall/global")),
    [scope],
  );
  // every rule, so a link to edit one opens it from any rule set
  const all = useLoad(() => api.get<Rule[]>("/rules"));
  const hits = useLoad(() => api.get<FirewallHits>("/firewall/hits"));
  // while another rule set loads, the previous answer is still held: use it only if it is this rule set's
  const held = set.data && "network_id" in set.data ? (set.data as NetworkFirewall) : null;
  const net = scope && held?.network_id === scope ? held : null;
  const shownRules = (scope ? net : !held && set.data) ? set.data!.rules : null;
  const rules = { data: shownRules, error: set.error || all.error, reload: () => { set.reload(); all.reload(); hits.reload(); } };
  const netName = (id: string) => objects.networks.find((n) => n.id === id)?.name ?? id;
  const editing = canEdit ? params.get("edit") : null;
  const copying = canEdit ? params.get("copy") : null;
  const selected = all.data?.find((r) => r.id === (editing || copying));
  const initial = selected
    ? {
        ...toDraft(selected),
        ...(copying ? { name: ("Copy of " + selected.name).slice(0, 64), enabled: false } : {}),
      }
    : canEdit && !editing && !copying
      ? (() => { const d = fromLink(params); return d && { ...d, network: d.network ?? (scope || null) }; })()
      : null;
  const reset = { edit: "", copy: "", new: "", from: "", to: "", device: "", check: "", network: "", route: "" };
  function navigate(fields: Record<string, string>, replace = false) {
    setErr(null);
    say("");
    setPending(false);
    change({ ...reset, ...fields }, replace);
    document.querySelector(".page")?.scrollTo(0, 0);
  }
  async function run(fn: () => Promise<unknown>, message: string) {
    if (saving) return;
    save(true);
    setErr(null);
    say("");
    try {
      const r = await fn();
      if (initial) navigate({}, true);
      setPending(isPending(r));
      if (!isPending(r)) say(message);
      rules.reload();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      save(false);
    }
  }
  const visible = (rules.data ?? []).filter((r) => {
    const keys = [...r.src, ...r.dst];
    return (
      (!path || policyPath(r.dst) === path) &&
      (!status || r.status === status || r.action === status) &&
      [r.name, ...keys, ...keys.map(objects.describe), ...r.ports, ...r.ports.map(serviceName), ...r.require_posture]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase())
    );
  });
  const back = () => navigate({}, true);
  // the list follows changes made elsewhere and new hit counts; an open editor is left alone
  useLive(["policy_changed", "network_changed", "health_changed"], () => { if (!initial) { rules.reload(); objects.refresh(); checks.reload(); } });
  useEffect(() => { const t = window.setInterval(() => { if (!document.hidden) hits.reload(); }, 30000); return () => window.clearInterval(t); }, [hits.reload]);
  const create = () => navigate(scope ? { network: scope } : { new: "1" });
  const setDefault = async (on: boolean) => {
    if (!net) return;
    if (!on && !(await confirmAction({
      title: "Stop members reaching each other?",
      body: "Members of this network can then reach each other only where a rule allows it.",
      action: "Turn off", danger: true,
    }))) return;
    run(() => api.put("/networks/" + net.network_id + "/firewall/default", { members_can_reach: on }),
      on ? "Members can now reach each other." : "Members no longer reach each other by default.");
  };
  // global rules decide in a network too, whatever its own rules say
  const inherited = net && all.data ? all.data.filter((r) => net.inherited.includes(r.id)) : null;
  const wideOpen = (inherited ?? []).filter((r) => r.status === "active" && r.action === "allow" && r.ports.includes("any"));
  const row = (r: Rule, builtin = false, global = false) => (
    <tr key={r.id} className={builtin ? "builtin" : undefined}>
      <td>
        <strong>{r.name}</strong>
        <small>{builtin ? "Default of this network" : policyPath(r.dst)}</small>
        <Badge kind={STATUS[r.status]?.[0] ?? ""}>{STATUS[r.status]?.[1] ?? r.status}</Badge>
      </td>
      <td><Chips values={r.src} objects={objects} /></td>
      <td><Chips values={r.dst} objects={objects} /></td>
      <td>{r.ports.map((k) => k === "any" && r.action === "allow" && !builtin
        ? <span key={k} title="Every port and protocol is open. Name the services this rule needs."><Badge kind="pending">All services</Badge></span>
        : <div title={k} key={k}>{serviceName(k)}</div>)}</td>
      <td>
        {r.schedule ? describeSchedule(r) : r.valid_from || r.valid_until ? "Fixed dates" : "Always"}
        {r.valid_from && <small>From {when(r.valid_from)}</small>}
        {r.valid_until && <small>Until {when(r.valid_until)}</small>}
        <RuleEnd rule={r} canExtend={canEdit && !saving && !global} run={(f) => run(f, "Rule extended.")} />
        {!!r.require_posture.length && <small>Requires {r.require_posture.join(", ")}</small>}
        {r.min_health && <small>Source must be {r.min_health === "healthy" ? HEALTH.healthy[1].toLowerCase() : "healthy or at risk"}</small>}
        {r.remediation && <small>Open while quarantined</small>}
        {r.requestable && <small>Request up to {r.max_request_minutes} min</small>}
        {r.mfa_max_age_minutes != null && <small>MFA within {minutesText(r.mfa_max_age_minutes)}</small>}
      </td>
      <td>{actionBadge(r.action)}{r.log && <small>Logged</small>}</td>
      <td className="num">{hitText(r.hits, r.last_hit_at)}</td>
      {canEdit && (
        <td>
          {global ? <a href={"/policy?edit=" + r.id}>Edit global rule</a> : builtin ? (
            <label className="check" title="Members can reach each other">
              <input type="checkbox" aria-label="Members can reach each other" checked={net?.members_can_reach ?? false} disabled={saving}
                onChange={(e) => setDefault(e.target.checked)} />
              {net?.members_can_reach ? "On" : "Off"}
            </label>
          ) : (
            <div className="pf-manage">
              <button className="link" disabled={saving} onClick={() => navigate({ edit: r.id })}>Edit</button>
              <button className="link" disabled={saving} onClick={() => navigate({ copy: r.id })}>Clone</button>
              <button className="link" disabled={saving} onClick={() =>
                confirmAction({
                  title: "Delete rule “" + r.name + "”?",
                  body: "The rule is removed and stops applying to the devices it covers.",
                  action: "Delete rule",
                  danger: true,
                }).then(async (ok) => ok && run(() => api.del("/rules/" + r.id), "Rule deleted."))
              }>Delete</button>
            </div>
          )}
        </td>
      )}
    </tr>
  );
  const nothing = rules.data && !rules.data.length && !net;
  return (
    <Page
      title={initial ? (editing ? "Edit rule" : "New rule") : "Firewall rules"}
      actions={
        initial ? (
          <button type="button" className="ghost" disabled={saving} onClick={back}>
            All rules
          </button>
        ) : (
          canEdit && (
            <button disabled={saving} onClick={create}>
              + Create rule
            </button>
          )
        )
      }
    >
      <div className="pf">
        <Err msg={rules.error || objects.errors || checks.error} />
        <PendingNote show={pending} />
        {notice && (
          <div role="status" className="ok">
            {notice}
          </div>
        )}
        {initial ? (
          <RuleForm
            key={params.toString()}
            initial={initial}
            objects={objects}
            checks={checks.data ?? []}
            ruleId={editing}
            busy={saving}
            error={err}
            cancel={back}
            submit={(body) =>
              run(
                () => (editing ? api.put("/rules/" + editing, body)
                  : body.network ? api.post("/networks/" + body.network + "/firewall/rules", body)
                  : api.post("/firewall/global/rules", body)),
                editing ? "Rule updated." : "Rule created.",
              )
            }
          />
        ) : editing || copying ? (
          <div className="empty">
            {all.data ? "Rule unavailable." : "Loading rule…"}{" "}
            <button className="link" onClick={back}>
              All rules
            </button>
          </div>
        ) : (
          <>
            <Err msg={err} />
            {!network && (
              <Toolbar>
                <select aria-label="Rule set" value={scope} onChange={(e) => change({ ...reset, set: e.target.value }, true)}>
                  <option value="">Global rules</option>
                  {objects.networks.map((n) => <option key={n.id} value={n.id}>Rules of {n.name}</option>)}
                </select>
              </Toolbar>
            )}
            {nothing ? (
              <Empty
                title={scope ? "No rules for this network yet" : "No firewall rules yet"}
                action={canEdit && <button onClick={create}>Create rule</button>}
              >
                Everything is denied until a rule allows it, except between members of a network where "Members can reach
                each other" is on. A rule says which devices, users or networks may reach which others, on
                which services, and under which conditions.
              </Empty>
            ) : (
              <>
                <Toolbar>
                  <Search value={q} onChange={query} label="Search rules, devices or services" />
                  <select aria-label="Filter path" value={path} onChange={(e) => via(e.target.value)}>
                    <option value="">All paths</option>
                    {["Mesh", "Subnet", "Internet exit", "Mixed"].map((p) => (
                      <option key={p}>{p}</option>
                    ))}
                  </select>
                  <select aria-label="Filter action or status" value={status} onChange={(e) => filter(e.target.value)}>
                    <option value="">Action &amp; status</option>
                    <option value="allow">Allow</option>
                    <option value="deny">Deny</option>
                    <option value="isolate">Isolate</option>
                    {Object.entries(STATUS).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v[1]}
                      </option>
                    ))}
                  </select>
                </Toolbar>
                <div className="line small muted">
                  <span>
                    {visible.length} of {rules.data?.length ?? 0} rules{scope ? " in " + netName(scope) : " for all networks"}
                  </span>
                  <span>{net ? (net.members_can_reach ? "Members can reach each other, then default deny" : "Default deny") : "Default deny, except where a network lets its members reach each other"}{!!inherited?.length && <> · <a href="#inherited">{inherited.length} global {inherited.length === 1 ? "rule also applies" : "rules also apply"}</a></>} · Deny and isolation take precedence over allow · Listed in saved order, which does not affect access</span>
                </div>
                <FirewallCaveat hits={hits.data} />
                {!scope && hits.data && <p className="caveat">Connections no rule allowed: {hitText(hits.data.default_deny.hits, hits.data.default_deny.last_hit_at)} · <a href="/monitor?tab=flows&action=deny">See them in the flow log</a></p>}
                <div className="table-wrap policies">
                  <table>
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Source</th>
                        <th>Destination</th>
                        <th>Service</th>
                        <th>Schedule &amp; conditions</th>
                        <th>Action</th>
                        <th className="num">Hits</th>
                        {canEdit && <th>Manage</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {net && row({ ...BUILTIN, ...net.default_rule }, true)}
                      {visible.map((r) => row(r))}
                    </tbody>
                  </table>
                </div>
                {!visible.length && (
                  <div className="empty">{rules.data ? (rules.data.length ? "No matching rules." : "No rules of its own yet.") : "Loading rules…"}</div>
                )}
                {inherited && <section id="inherited" aria-label="Global rules that also apply here">
                  <h2 className="sub-title">Global rules that also apply here</h2>
                  <p className="muted small">{inherited.length ? "These cover members of this network too. They count together with the rules above, and are changed under Policy."
                    : "No global rule covers members of this network."}</p>
                  {wideOpen.map((r) => <p key={r.id} className="note warn">“{r.name}” opens every service between the devices it names, not only what its name or this network’s own rules suggest.</p>)}
                  {!!inherited.length && <div className="table-wrap policies"><table>
                    <thead><tr><th>Rule</th><th>Source</th><th>Destination</th><th>Service</th><th>Schedule &amp; conditions</th><th>Action</th><th className="num">Hits</th>{canEdit && <th>Manage</th>}</tr></thead>
                    <tbody>{inherited.map((r) => row(r, false, true))}</tbody>
                  </table></div>}
                </section>}
              </>
            )}
          </>
        )}
      </div>
    </Page>
  );
}

function RuleForm(props: {
  initial: Draft;
  objects: Objects;
  checks: PostureCheck[];
  ruleId: string | null;
  busy: boolean;
  error: string | null;
  cancel: () => void;
  submit: (body: RuleBody) => void;
}) {
  const { objects, checks } = props;
  const [d, setDraft] = useState(props.initial);
  const [path, via] = useState(policyPath(splitList(d.dst)));
  const [savedMesh, rememberMesh] = useState("");
  const [savedSubnet, rememberSubnet] = useState("");
  const [times, toggleTimes] = useState(!!(d.scheduled || d.from || d.until));
  const set = (p: Partial<Draft>) => setDraft({ ...d, ...p });
  const isolate = d.action === "isolate";
  const allow = d.action === "allow";
  const deny = d.action === "deny";
  const setName = d.network ? objects.networks.find((n) => n.id === d.network)?.name ?? d.network : "";
  const body = toBody({ ...d, name: d.name.trim() });
  const routed = body.dst.filter((v) => v.startsWith("net:")).map((v) => v.slice(4));
  const mesh = body.dst.filter((v) => !v.startsWith("net:"));
  const matched = objects.routes.filter((r) => routed.some((c) => coversRoute(c, r.cidr)));
  const missing = routed.filter(
    (c) => !matched.some((r) => r.state === "Ready" && coversRoute(c, r.cidr) && (c !== "0.0.0.0/0" || r.cidr === c)),
  );
  const goodScope = (c: PostureCheck) =>
    (!c.device_id || d.src === "device:" + c.device_id) && (!c.network_id || d.src === "network:" + c.network_id);
  const scoped = checks.filter((c) => goodScope(c) || d.posture.includes(c.name));
  const unresolved = d.posture.filter((name) => !checks.some((c) => c.name === name));
  const staleCheck = allow && d.posture.some((name) => !checks.some((c) => c.name === name && goodScope(c)));
  const setWindow = (i: number, w: Partial<Window>) =>
    set({ windows: d.windows.map((x, j) => (j === i ? { ...x, ...w } : x)) });
  const toggleDay = (i: number, day: Day) => {
    const w = d.windows[i];
    setWindow(i, { days: w.days.includes(day) ? w.days.filter((x) => x !== day) : [...w.days, day] });
  };
  const problem = !body.name
    ? "Enter a rule name."
    : !body.src.length
      ? "Select a source."
      : !body.dst.length
        ? "Select a destination."
        : body.src.length + body.dst.length > 256 || body.ports.length > 64
          ? "Use at most 256 objects and 64 services."
          : routed.some((v) => !validNet(v))
            ? "Check the destination CIDR."
            : isolate && routed.length
              ? "Isolation requires mesh objects."
              : !body.ports.length
                ? "Choose at least one service."
                : body.valid_from != null && body.valid_until != null && body.valid_until <= body.valid_from
                  ? "End time must be after start time."
                  : d.scheduled && (!d.tz.trim() || d.windows.some((w) => !w.days.length || !w.start || !w.end))
                    ? "Set the time zone, days and hours."
                    : staleCheck
                      ? "Remove health checks that no longer match the source."
                      : allow && d.mfaFresh && (d.mfaHours * 60 < 5 || d.mfaHours > 720)
                        ? "MFA must be within 5 minutes to 30 days."
                        : allow && d.requestable && (d.maxMinutes < 5 || d.maxMinutes > 10080)
                          ? "Set the request duration from 5 to 10,080 minutes."
                          : "";
  const overview = (values: string[]) => values.map(objects.describe).join(", ") || "Select an object";
  const advanced = d.posture.length + Number(d.mfaFresh) + Number(d.remediation) + Number(d.requestable);
  const summary = d.scheduled ? "Weekly schedule" : d.from || d.until ? "Fixed dates" : "Always";
  const net = body.src.find((s) => s.startsWith("network:"))?.slice(8);
  const swapPath = (next: string) => {
    if (next === path) return;
    const subnets = routed
      .filter((v) => v !== "0.0.0.0/0")
      .map((v) => "net:" + v)
      .join(", ");
    if (path === "Mesh" || path === "Mixed") rememberMesh(mesh.join(", "));
    if (path === "Subnet" || path === "Mixed") rememberSubnet(subnets);
    via(next);
    set({
      dst:
        next === "Internet exit"
          ? exitNet
          : next === "Mesh"
            ? path === "Mixed"
              ? mesh.join(", ")
              : savedMesh
            : path === "Mixed"
              ? subnets
              : savedSubnet,
    });
  };
  return (
    <form
      className="pf-form"
      onSubmit={(e) => {
        e.preventDefault();
        if (!problem && !props.busy) props.submit(body);
      }}
    >
      <div className="pf-left">
        <section className="card flush">
          <header>
            <Icon name="rules" size={18} />
            <h2>Rule details</h2>
            <label className="check pf-enable">
              <input type="checkbox" checked={d.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
              {d.enabled ? "Enabled" : "Disabled"}
            </label>
          </header>
          <div className="pf-row">
            <label htmlFor="pf-name">Name</label>
            <input
              id="pf-name"
              maxLength={64}
              value={d.name}
              placeholder="e.g. IT support to Windows servers"
              onChange={(e) => set({ name: e.target.value })}
            />
          </div>
          <div className="pf-row">
            <span>Action</span>
            <div>
              <div className="segment" role="group" aria-label="Rule action">
                <button type="button" aria-pressed={allow} onClick={() => set({ action: "allow" })}>
                  <i className="pf-dot" />
                  Allow
                </button>
                <button className="pf-deny" type="button" aria-pressed={deny} onClick={() => set({ action: "deny" })}>
                  <i className="pf-dot" />
                  Deny
                </button>
                <button
                  className="pf-deny"
                  type="button"
                  disabled={path !== "Mesh"}
                  aria-pressed={isolate}
                  onClick={() => set({ action: "isolate" })}
                >
                  <i className="pf-dot" />
                  Isolate
                </button>
              </div>
              {path !== "Mesh" && <small>Isolation is available between mesh objects.</small>}
              {deny && <small>Removes these connections even where an allow rule, in any rule set, grants them. One direction, like an allow.</small>}
              {isolate && <small>Blocks all services in both directions, including existing allow rules.</small>}
            </div>
          </div>
          <div className="pf-row">
            <span>Rule set</span>
            <div><strong>{d.network ? setName : "Global rules"}</strong>
              {d.network && <small>Matches approved members of this network only, on both sides.</small>}</div>
          </div>
          <div className="pf-row">
            <span>Log</span>
            <label className="check">
              <input type="checkbox" checked={d.log} onChange={(e) => set({ log: e.target.checked })} />
              Log the connections this rule decides in the flow log
            </label>
          </div>
          {d.network && allow && (
            <div className="pf-row">
              <label htmlFor="pf-health">Least health</label>
              <div>
                <select id="pf-health" value={d.minHealth} onChange={(e) => set({ minHealth: e.target.value as Draft["minHealth"] })}>
                  <option value="">Any health</option>
                  <option value="at_risk">Healthy or at risk</option>
                  <option value="healthy">Healthy only</option>
                </select>
                <small>The source's health in this network, under the profile the network requires.</small>
              </div>
            </div>
          )}
        </section>
        <section className="card flush">
          <header>
            <Icon name="topology" size={18} />
            <h2>Traffic path</h2>
            {net && (
              <a href={"/networks?id=" + net + "&tab=routing"} target="_blank" rel="noreferrer">
                Network routing ↗
              </a>
            )}
          </header>
          <div className="pf-row">
            <span>Route via</span>
            <div>
              <div className="segment" role="group" aria-label="Route via">
                {["Mesh", "Subnet", "Internet exit"].map((p) => (
                  <button
                    type="button"
                    key={p}
                    disabled={isolate && p !== "Mesh"}
                    aria-pressed={path === p}
                    onClick={() => swapPath(p)}
                  >
                    {p}
                  </button>
                ))}
              </div>
              {path === "Mixed" && (
                <small>Mixed destinations. Choosing a single path replaces the other destination types.</small>
              )}
            </div>
          </div>
          <div className="pf-row">
            <span>Source</span>
            <ObjectField
              label="Source"
              values={body.src}
              change={(v) => set({ src: v.join(", ") })}
              objects={objects}
            />
          </div>
          {(path === "Mesh" || path === "Mixed") && (
            <div className="pf-row">
              <span>Destination</span>
              <ObjectField
                label="Destination"
                values={mesh}
                change={(v) => set({ dst: [...v, ...routed.map((s) => "net:" + s)].join(", ") })}
                objects={objects}
              />
            </div>
          )}
          {(path === "Subnet" || path === "Mixed") && (
            <div className="pf-row">
              <span>Subnet</span>
              <ObjectField
                label="Subnet"
                routed
                values={routed.map((s) => "net:" + s)}
                objects={objects}
                change={(v) => set({ dst: [...mesh, ...v].join(", ") })}
              />
            </div>
          )}
          {path === "Internet exit" && (
            <div className="pf-row">
              <span>Destination</span>
              <div>
                <strong>0.0.0.0/0</strong>
                <small>
                  Clients must select an approved exit gateway. This broad destination can also match other approved
                  subnets.
                </small>
              </div>
            </div>
          )}
          {path !== "Mesh" && (
            <div className="pf-row">
              <span>Gateway</span>
              <div>
                {matched.map((r) => (
                  <div className="pf-gw" key={r.cidr + r.d.id}>
                    <a href={"/devices?device=" + r.d.id + "&tab=settings"} target="_blank" rel="noreferrer">
                      {r.d.name}
                    </a>{" "}
                    {r.cidr} <span className={"badge " + (r.state === "Ready" ? "approved" : "")}>{r.state}</span>
                  </div>
                ))}
                {!matched.length && (
                  <small>{routed.length ? "No matching gateway" : "Select a subnet to find gateways."}</small>
                )}
                {!!missing.length && (
                  <div className="note warn">
                    No ready gateway for {missing.join(", ")}. The rule can be saved in advance. Traffic requires an
                    approved route and a reachable gateway.
                  </div>
                )}
                <button type="button" className="link" onClick={objects.refresh}>
                  Refresh gateways
                </button>
              </div>
            </div>
          )}
          <div className="pf-row">
            <span>Service</span>
            {isolate ? (
              <strong>All services blocked</strong>
            ) : (
              <Services values={body.ports} change={(v) => set({ ports: v.join(", ") })} />
            )}
          </div>
        </section>
        <section className="card flush pf-more">
          <details open={times} onToggle={(e) => toggleTimes(e.currentTarget.open)}>
            <summary>
              Schedule <span>{summary}</span>
            </summary>
            <div className="pf-extra">
              <div className="grid2">
                <label>
                  Starts{" "}
                  <input type="datetime-local" value={d.from} onChange={(e) => set({ from: e.target.value })} />
                </label>
                <label>
                  Ends{" "}
                  <input type="datetime-local" value={d.until} onChange={(e) => set({ until: e.target.value })} />
                </label>
              </div>
              <label className="check">
                <input type="checkbox" checked={d.scheduled} onChange={(e) => set({ scheduled: e.target.checked })} />{" "}
                Only during set hours
              </label>
              {d.scheduled && (
                <div className="schedule">
                  <label>
                    Time zone{" "}
                    <input value={d.tz} placeholder="Asia/Riyadh" onChange={(e) => set({ tz: e.target.value })} />
                  </label>
                  {d.windows.map((w, i) => (
                    <div className="window" key={i}>
                      {DAYS.map((day) => (
                        <label key={day} className="check day">
                          <input type="checkbox" checked={w.days.includes(day)} onChange={() => toggleDay(i, day)} />{" "}
                          {day}
                        </label>
                      ))}
                      <input
                        type="time"
                        aria-label="opens"
                        value={w.start}
                        onChange={(e) => setWindow(i, { start: e.target.value })}
                      />
                      <span>to</span>
                      <input
                        aria-label="closes"
                        value={w.end}
                        placeholder="17:00 or 24:00"
                        onChange={(e) => setWindow(i, { end: e.target.value })}
                      />
                      {d.windows.length > 1 && (
                        <button
                          type="button"
                          className="ghost"
                          onClick={() => set({ windows: d.windows.filter((_, j) => j !== i) })}
                        >
                          Remove
                        </button>
                      )}
                    </div>
                  ))}
                  <button
                    type="button"
                    className="ghost"
                    onClick={() => set({ windows: [...d.windows, { days: ["sat"], start: "09:00", end: "13:00" }] })}
                  >
                    Add hours
                  </button>
                </div>
              )}
            </div>
          </details>
          {allow && (
            <details
              open={
                !!(
                  props.initial.posture.length ||
                  props.initial.requestable ||
                  props.initial.remediation ||
                  props.initial.mfaFresh
                )
              }
            >
              <summary>
                Security conditions <span>{advanced ? advanced + " selected" : "Optional"}</span>
              </summary>
              <div className="pf-extra">
                {unresolved.map((name) => (
                  <label key={name} className="check">
                    <input
                      type="checkbox"
                      checked
                      onChange={() => set({ posture: d.posture.filter((v) => v !== name) })}
                    />
                    {name} (unavailable)
                  </label>
                ))}
                {scoped.length > 0 && (
                  <div className="row wrap">
                    <span className="muted">Required source checks</span>
                    {scoped.map((c) => (
                      <label key={c.name} className="check">
                        <input
                          type="checkbox"
                          checked={d.posture.includes(c.name)}
                          onChange={(e) =>
                            set({
                              posture: e.target.checked
                                ? [...d.posture, c.name]
                                : d.posture.filter((x) => x !== c.name),
                            })
                          }
                        />{" "}
                        {c.name}
                        {!goodScope(c) && " (source changed)"}
                      </label>
                    ))}
                  </div>
                )}
                <label className="check">
                  <input type="checkbox" checked={d.mfaFresh} onChange={(e) => set({ mfaFresh: e.target.checked })} />{" "}
                  Require recent MFA for the source user
                </label>
                {d.mfaFresh && (
                  <label>
                    MFA within (hours)
                    <input
                      type="number"
                      min={5 / 60}
                      max={720}
                      step="any"
                      value={d.mfaHours}
                      onChange={(e) => set({ mfaHours: Number(e.target.value) })}
                    />
                  </label>
                )}
                <label className="check">
                  <input
                    type="checkbox"
                    checked={d.remediation}
                    onChange={(e) => set({ remediation: e.target.checked })}
                  />{" "}
                  Keep this open for quarantined devices (for patch and antivirus servers)
                </label>
                <label className="check">
                  <input
                    type="checkbox"
                    checked={d.requestable}
                    onChange={(e) => set({ requestable: e.target.checked })}
                  />{" "}
                  Require an approved, time-limited access request
                </label>
                {d.requestable && (
                  <label>
                    Longest request (minutes)
                    <input
                      type="number"
                      min={5}
                      max={10080}
                      value={d.maxMinutes}
                      onChange={(e) => set({ maxMinutes: Number(e.target.value) })}
                    />
                  </label>
                )}
              </div>
            </details>
          )}
          {/* The stored position only sorts the list and is saved unchanged; it never decides access. */}
          <small>Isolation takes precedence over every allow rule.</small>
        </section>
      </div>
      <aside className="pf-side" aria-label="Rule summary">
        <section className="card flush">
          <header>
            <h2>Rule summary</h2>
            <span className={"badge " + (!d.enabled ? "" : allow ? "approved" : "revoked")}>
              {!d.enabled ? "Disabled" : isolate ? "Isolate" : deny ? "Deny" : "Allow"}
            </span>
          </header>
          <div className="pf-flow">
            <div>
              <i>
                <Icon name={objects.lookup.get(body.src[0])?.icon || "devices"} size={18} />
              </i>
              <small>Source</small>
              <strong>{overview(body.src)}</strong>
            </div>
            <div className="pf-mid">
              <i>
                <Icon name="rules" size={16} />
              </i>
              <small>
                {isolate
                  ? "Blocked both ways"
                  : deny
                  ? "Denied"
                  : path === "Mesh"
                    ? "Mesh access"
                    : path === "Subnet"
                      ? "Subnet gateway"
                      : path}
              </small>
              <strong>
                {isolate ? "All services" : body.ports.map(serviceName).join(", ") || "Select a service"}
              </strong>
            </div>
            <div>
              <i>
                <Icon
                  name={routed.length ? "topology" : objects.lookup.get(body.dst[0])?.icon || "devices"}
                  size={18}
                />
              </i>
              <small>Destination</small>
              <strong>{overview(body.dst)}</strong>
            </div>
          </div>
          <div className="pf-meta">
            <div>
              <span>Schedule</span>
              <strong>{summary}</strong>
            </div>
            {allow && (
              <div>
                <span>Conditions</span>
                <strong>{advanced ? advanced + " selected" : "None"}</strong>
              </div>
            )}
            {isolate ? (
              <p>Isolation blocks all connections between the selected peers.</p>
            ) : deny ? (
              <p>The sources cannot open these connections, whatever allow rules say.</p>
            ) : (
              <p>Only sources can initiate these connections. Replies are automatic.</p>
            )}
            {(body.src.includes("*") ||
              body.dst.includes("*") ||
              (!isolate && body.ports.includes("any")) ||
              (d.remediation && allow)) && (
              <div className="note warn">
                Review this broad rule before saving.{" "}
                {d.remediation && allow ? "It also applies to quarantined devices." : ""}
              </div>
            )}
          </div>
          <DraftPreview
            scenario={{ kind: "rule", rule: body, id: props.ruleId }}
            disabled={!!problem || props.busy}
          />
          <div className="pf-save">
            <Err msg={props.error} />
            {problem && <small aria-live="polite">{problem}</small>}
            <div>
              <button type="button" className="ghost" disabled={props.busy} onClick={props.cancel}>
                Cancel
              </button>
              <button disabled={!!problem || props.busy}>
                {props.busy ? "Saving…" : props.ruleId ? "Save changes" : "Create rule"}
              </button>
            </div>
          </div>
        </section>
      </aside>
    </form>
  );
}
