import { DraftPreview } from "./Simulator";
import { useState } from "react";
import { api, Day, DAYS, minutesText, PostureCheck, Rule, RuleBody, Window, when } from "../api";
import { Search, Badge, confirmAction, Err, isPending, Page, PendingNote, splitList, useLoad } from "../ui";

import { Icon } from "../icons";
import { useParams } from "./security";
import {
  Chips,
  ObjectField,
  Objects,
  Services,
  RoutingTable,
  coversRoute,
  exitNet,
  serviceName,
  useObjects,
  validNet,
} from "./PolicyObjects";
import "./policy.css";

type Draft = {
  name: string;
  src: string;
  dst: string;
  ports: string;
  enabled: boolean;
  position: number;
  action: "allow" | "isolate";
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
  return {
    name: d.name,
    enabled: d.enabled,
    position: d.position,
    src: splitList(d.src),
    dst: splitList(d.dst).map((v) => (/^\d+[.\d]*\/\d+$/.test(v) ? "net:" + v : v)),
    ports: d.action === "isolate" ? ["any"] : splitList(d.ports),
    action: d.action,
    schedule: d.scheduled ? { tz: d.tz, windows: d.windows } : null,
    valid_from: fromLocalInput(d.from),
    valid_until: fromLocalInput(d.until),
    require_posture: d.action === "isolate" ? [] : d.posture,
    remediation: d.action === "isolate" ? false : d.remediation,
    requestable: d.action === "isolate" ? false : d.requestable,
    max_request_minutes: d.maxMinutes,
    mfa_max_age_minutes: d.action === "allow" && d.mfaFresh ? Math.round(d.mfaHours * 60) : null,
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

export default function Rules({ canEdit }: { canEdit: boolean }) {
  const rules = useLoad(() => api.get<Rule[]>("/rules"));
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
  const [scope, limit] = useState("");
  const editing = canEdit ? params.get("edit") : null;
  const copying = canEdit ? params.get("copy") : null;
  const selected = rules.data?.find((r) => r.id === (editing || copying));
  const initial = selected
    ? {
        ...toDraft(selected),
        ...(copying ? { name: ("Copy of " + selected.name).slice(0, 64), enabled: false } : {}),
      }
    : canEdit && !editing && !copying
      ? fromLink(params)
      : null;
  const routing = params.get("tab") === "routing";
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
      (!scope || keys.includes("network:" + scope)) &&
      (!path || policyPath(r.dst) === path) &&
      (!status || r.status === status || r.action === status) &&
      [r.name, ...keys, ...keys.map(objects.describe), ...r.ports, ...r.ports.map(serviceName), ...r.require_posture]
        .join(" ")
        .toLowerCase()
        .includes(q.trim().toLowerCase())
    );
  });
  const back = () => navigate({}, true);
  return (
    <Page
      title={initial ? (editing ? "Edit policy" : "New policy") : "Access rules"}
      actions={
        initial ? (
          <button type="button" className="ghost" disabled={saving} onClick={back}>
            {routing ? "Routing table" : "All policies"}
          </button>
        ) : (
          canEdit && (
            <button disabled={saving} onClick={() => navigate(scope ? { network: scope } : { new: "1" })}>
              + Create policy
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
                () => (editing ? api.put("/rules/" + editing, body) : api.post("/rules", body)),
                editing ? "Policy updated." : "Policy created.",
              )
            }
          />
        ) : editing || copying ? (
          <div className="pf-empty">
            {rules.data ? "Policy unavailable." : "Loading policy…"}{" "}
            <button className="link" onClick={back}>
              All policies
            </button>
          </div>
        ) : (
          <>
            <Err msg={err} />
            <nav className="net-tabs" aria-label="Policy views">
              <button
                className="ghost"
                aria-current={!routing ? "page" : undefined}
                onClick={() => navigate({ tab: "" })}
              >
                Firewall policies
              </button>
              <button
                className="ghost"
                aria-current={routing ? "page" : undefined}
                onClick={() => navigate({ tab: "routing" })}
              >
                Routing table
              </button>
              <a href="/firewall">Firewall matrix ↗</a>
              <a href="/simulator">Policy simulator ↗</a>
            </nav>
            {routing ? (
              <RoutingTable objects={objects} rules={rules.data ?? []} canEdit={canEdit} />
            ) : (
              <>
                <div className="pf-tools">
                  <Search value={q} onChange={query} label="Search policies, devices or services" />
                  <select aria-label="Filter network" value={scope} onChange={(e) => limit(e.target.value)}>
                    <option value="">All networks</option>
                    {objects.networks.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name}
                      </option>
                    ))}
                  </select>
                  <select aria-label="Filter path" value={path} onChange={(e) => via(e.target.value)}>
                    <option value="">All paths</option>
                    {["Mesh", "Subnet", "Internet exit", "Mixed"].map((p) => (
                      <option key={p}>{p}</option>
                    ))}
                  </select>
                  <select
                    aria-label="Filter action or status"
                    value={status}
                    onChange={(e) => filter(e.target.value)}
                  >
                    <option value="">Action &amp; status</option>
                    <option value="allow">Allow</option>
                    <option value="isolate">Isolate</option>
                    {Object.entries(STATUS).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v[1]}
                      </option>
                    ))}
                  </select>
                  <button
                    className="ghost"
                    onClick={() => {
                      rules.reload();
                      objects.refresh();
                      checks.reload();
                    }}
                  >
                    Refresh
                  </button>
                </div>
                <div className="pf-info">
                  <span>
                    {visible.length} of {rules.data?.length ?? 0} policies
                  </span>
                  <span>Default deny · Isolation takes precedence over allow</span>
                </div>
                <div className="pf-table pf-policies">
                  <table>
                    <thead>
                      <tr>
                        <th>Policy</th>
                        <th>Source</th>
                        <th>Destination</th>
                        <th>Service</th>
                        <th>Schedule &amp; conditions</th>
                        <th>Action</th>
                        {canEdit && <th>Manage</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {visible.map((r) => (
                        <tr key={r.id}>
                          <td>
                            <strong>{r.name}</strong>
                            <small>
                              {policyPath(r.dst)} · Order {r.position}
                            </small>
                            <Badge kind={STATUS[r.status][0]}>{STATUS[r.status][1]}</Badge>
                          </td>
                          <td>
                            <Chips values={r.src} objects={objects} />
                          </td>
                          <td>
                            <Chips values={r.dst} objects={objects} />
                          </td>
                          <td>
                            {r.ports.map((k) => (
                              <div title={k} key={k}>
                                {serviceName(k)}
                              </div>
                            ))}
                          </td>
                          <td>
                            {r.schedule
                              ? describeSchedule(r)
                              : r.valid_from || r.valid_until
                                ? "Fixed dates"
                                : "Always"}
                            {r.valid_from && <small>From {when(r.valid_from)}</small>}
                            {r.valid_until && <small>Until {when(r.valid_until)}</small>}
                            {!!r.require_posture.length && <small>Requires {r.require_posture.join(", ")}</small>}
                            {r.remediation && <small>Remediation</small>}
                            {r.requestable && <small>Request up to {r.max_request_minutes} min</small>}
                            {r.mfa_max_age_minutes != null && (
                              <small>MFA within {minutesText(r.mfa_max_age_minutes)}</small>
                            )}
                          </td>
                          <td>
                            <span className={"pf-state " + (r.action === "allow" ? "good" : "block")}>
                              {r.action === "allow" ? "Allow" : "Isolate"}
                            </span>
                          </td>
                          {canEdit && (
                            <td>
                              <div className="pf-manage">
                                <button className="link" disabled={saving} onClick={() => navigate({ edit: r.id })}>
                                  Edit
                                </button>
                                <button className="link" disabled={saving} onClick={() => navigate({ copy: r.id })}>
                                  Clone
                                </button>
                                <button
                                  className="link"
                                  disabled={saving}
                                  onClick={() =>
                                    confirmAction({
                                      title: "Delete policy “" + r.name + "”?",
                                      body: "The policy is removed and stops applying to the devices it covers.",
                                      action: "Delete policy",
                                      danger: true,
                                    }).then(async (ok) => ok && run(() => api.del("/rules/" + r.id), "Policy deleted."))
                                  }
                                >
                                  Delete
                                </button>
                              </div>
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                {!visible.length && (
                  <div className="pf-empty">{rules.data ? "No matching policies." : "Loading policies…"}</div>
                )}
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
  const staleCheck = !isolate && d.posture.some((name) => !checks.some((c) => c.name === name && goodScope(c)));
  const setWindow = (i: number, w: Partial<Window>) =>
    set({ windows: d.windows.map((x, j) => (j === i ? { ...x, ...w } : x)) });
  const toggleDay = (i: number, day: Day) => {
    const w = d.windows[i];
    setWindow(i, { days: w.days.includes(day) ? w.days.filter((x) => x !== day) : [...w.days, day] });
  };
  const problem = !body.name
    ? "Enter a policy name."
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
                      : !isolate && d.mfaFresh && (d.mfaHours * 60 < 5 || d.mfaHours > 720)
                        ? "MFA must be within 5 minutes to 30 days."
                        : !isolate && d.requestable && (d.maxMinutes < 5 || d.maxMinutes > 10080)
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
        <section className="pf-section">
          <header>
            <Icon name="rules" size={18} />
            <h2>Policy details</h2>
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
              <div className="pf-seg" role="group" aria-label="Policy action">
                <button type="button" aria-pressed={!isolate} onClick={() => set({ action: "allow" })}>
                  <i className="pf-dot" />
                  Allow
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
              {isolate && <small>Blocks all services in both directions, including existing allow policies.</small>}
            </div>
          </div>
        </section>
        <section className="pf-section">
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
              <div className="pf-seg" role="group" aria-label="Route via">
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
                    {r.cidr} <span className={"pf-state " + (r.state === "Ready" ? "good" : "")}>{r.state}</span>
                  </div>
                ))}
                {!matched.length && (
                  <small>{routed.length ? "No matching gateway" : "Select a subnet to find gateways."}</small>
                )}
                {!!missing.length && (
                  <div className="pf-note">
                    No ready gateway for {missing.join(", ")}. The policy can be saved in advance. Traffic requires an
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
        <section className="pf-section pf-more">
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
          {!isolate && (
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
          <details>
            <summary>
              Advanced <span>Order {d.position}</span>
            </summary>
            <div className="pf-extra">
              <label>
                Display order
                <input
                  type="number"
                  min={-2147483648}
                  max={2147483647}
                  value={d.position}
                  onChange={(e) => set({ position: Number(e.target.value) })}
                />
              </label>
              <small>Order controls the list. Isolation takes precedence over every allow policy.</small>
            </div>
          </details>
        </section>
      </div>
      <aside className="pf-side" aria-label="Policy summary">
        <section className="pf-section">
          <header>
            <h2>Policy summary</h2>
            <span className={"pf-state " + (!d.enabled ? "" : isolate ? "block" : "good")}>
              {!d.enabled ? "Disabled" : isolate ? "Isolate" : "Allow"}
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
            {!isolate && (
              <div>
                <span>Conditions</span>
                <strong>{advanced ? advanced + " selected" : "None"}</strong>
              </div>
            )}
            {isolate ? (
              <p>Isolation blocks all connections between the selected peers.</p>
            ) : (
              <p>Only sources can initiate these connections. Replies are automatic.</p>
            )}
            {(body.src.includes("*") ||
              body.dst.includes("*") ||
              (!isolate && body.ports.includes("any")) ||
              (d.remediation && !isolate)) && (
              <div className="pf-note">
                Review this broad policy before saving.{" "}
                {d.remediation && !isolate ? "It also applies to quarantined devices." : ""}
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
                {props.busy ? "Saving…" : props.ruleId ? "Save changes" : "Create policy"}
              </button>
            </div>
          </div>
        </section>
      </aside>
    </form>
  );
}
