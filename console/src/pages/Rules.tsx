import { RecordTable } from "../recordTable";
import { DraftPreview } from "./DraftPreview";
import { RuleEnd } from "../attention";
import { useEffect, useState } from "react";
import { api, Day, DAYS, FirewallHits, minutesText, NetworkFirewall, PostureCheck, Rule, RuleAction, RuleBody, RuleSet, RuleSetReview, When, Window, when } from "../api";
import { Search, Badge, confirmAction, Empty, Err, isPending, Page, PendingNote, splitList, Toolbar, useLoad } from "../ui";
import { actionBadge, FirewallCaveat, hitText } from "./Firewall";
import { useLive } from "../live";

import { Icon } from "../icons";
import { Conditions, countWhen, describeWhen, ruleBody, sourceWhen, whenProblem } from "./Conditions";
import { changeBadge, hintText, History, Review, setPath, Templates } from "./RuleSets";
import { ago } from "../words";
import { useParams } from "./security";
import {
  Chips,
  ObjectField,
  Objects,
  Services,
  coversRoute,
  exitNet,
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
  /** What source and destination devices must meet (allow rules). */
  srcWhen: When | null;
  dstWhen: When | null;
  scheduled: boolean;
  tz: string;
  windows: Window[];
  from: string;
  until: string;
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
  srcWhen: null,
  dstWhen: null,
  scheduled: false,
  tz: localTz,
  windows: [{ days: ["sun", "mon", "tue", "wed", "thu"], start: "08:00", end: "17:00" }],
  from: "",
  until: "",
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

function toBody(d: Draft, objects: Objects): RuleBody {
  // conditions belong to allow rules; deny and isolation rules take none
  const allow = d.action === "allow";
  const dst = splitList(d.dst).map((v) => (/^\d+[.\d]*\/\d+$/.test(v) ? "net:" + v : v));
  return {
    name: d.name,
    enabled: d.enabled,
    position: d.position,
    src: splitList(d.src),
    dst,
    ports: d.action === "isolate" ? ["any"] : splitList(d.ports),
    action: d.action,
    network: d.network,
    log: d.log,
    // both are part of the source conditions now
    min_health: null,
    require_posture: [],
    src_when: allow ? d.srcWhen : null,
    // a subnet has no health or client to ask about
    dst_when: allow && !dst.some(objects.subnet) ? d.dstWhen : null,
    schedule: d.scheduled ? { tz: d.tz, windows: d.windows } : null,
    valid_from: fromLocalInput(d.from),
    valid_until: fromLocalInput(d.until),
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
    srcWhen: sourceWhen(r),
    dstWhen: r.dst_when ?? null,
    scheduled: !!r.schedule,
    tz: r.schedule?.tz ?? localTz,
    windows: r.schedule?.windows ?? empty.windows,
    from: toLocalInput(r.valid_from),
    until: toLocalInput(r.valid_until),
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
  if (src && check && /^[\w.-]{1,64}$/.test(check)) return { ...empty, src, srcWhen: { all: [{ posture: { check } }] } };
  if (valid.test(network)) return { ...empty, src, dst: network };
  return params.get("new") === "1" ? empty : null;
}

function policyPath(dst: string[], objects: Objects) {
  const nets = dst.filter(objects.subnet);
  if (!nets.length) return "Mesh";
  if (nets.length !== dst.length || (nets.includes(exitNet) && nets.length > 1)) return "Mixed";
  return nets.includes(exitNet) ? "Internet exit" : "Subnet";
}

/**
 * Firewall rules: the global rules, or one network's rule set (`network`, or the rule set chosen on the
 * page) with its "members can reach each other" default. Hit counts come from devices that report.
 *
 * The address says which face of the rule set is shown (`view`): the rules that apply, which change at once;
 * the draft, which changes nothing until it is reviewed and published; its history; or the templates.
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
  const q = params.get("ruleSearch") ?? "", status = params.get("ruleStatus") ?? "", path = params.get("rulePath") ?? "";
  const query = (ruleSearch: string) => change({ ruleSearch }, true);
  const filter = (ruleStatus: string) => change({ ruleStatus }, true);
  const via = (rulePath: string) => change({ rulePath }, true);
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
  const base = setPath(scope);
  const info = useLoad(() => api.get<RuleSet>(base), [base]);
  const whole = info.data && (info.data.network ?? "") === scope ? info.data : null;
  const view = params.get("view") ?? "";
  const drafting = view === "draft" || view === "review";
  const draft = whole?.draft ?? null;
  const version = view.startsWith("version-") ? Number(view.slice(8)) : 0;
  const [undoable, canUndo] = useState(false);
  const held = set.data && "network_id" in set.data ? (set.data as NetworkFirewall) : null;
  const net = scope && held?.network_id === scope ? held : null;
  const shownRules = (scope ? net : !held && set.data) ? set.data!.rules : null;
  const rules = {
    data: drafting ? draft?.rules ?? null : shownRules,
    error: set.error || all.error || info.error,
    reload: () => { set.reload(); all.reload(); hits.reload(); info.reload(); },
  };
  const hints = (drafting ? draft?.hints : whole?.hints) ?? {};
  const changed = new Map(drafting ? draft?.changes.map((c) => [c.id, c.kind]) : []);
  const wrong = new Map(drafting ? draft?.problems.map((p) => [p.id, p.message]) : []);
  const reach = drafting ? draft?.members_can_reach ?? false : net?.members_can_reach ?? false;
  const netName = (id: string) => objects.networks.find((n) => n.id === id)?.name ?? id;
  const editing = canEdit ? params.get("edit") : null;
  const copying = canEdit ? params.get("copy") : null;
  const selected = (drafting ? draft?.rules : all.data)?.find((r) => r.id === (editing || copying));
  const initial = selected
    ? {
        ...toDraft(selected),
        ...(copying ? { name: ("Copy of " + selected.name).slice(0, 64), enabled: false } : {}),
      }
    : canEdit && !editing && !copying
      ? (() => { const d = fromLink(params); return d && { ...d, network: d.network ?? (scope || null) }; })()
      : null;
  // the draft as it is saved, with one rule put in: in place of `id`, or as a new one at the end
  const draftRules = (rs: Rule[]) => rs.map((r): { id?: string; rule: RuleBody } => ({ id: r.id, rule: ruleBody(r) }));
  const withRule = (body: RuleBody, id: string | null) => {
    const rs = draftRules(draft?.rules ?? []);
    const at = id ? rs.findIndex((r) => r.id === id) : -1;
    if (at >= 0) rs[at] = { id: rs[at].id, rule: body };
    else rs.push({ rule: body });
    return { rules: rs, at: at >= 0 ? at : rs.length - 1 };
  };
  const saveDraft = (rs: { id?: string; rule: RuleBody }[], members: boolean | null | undefined) =>
    api.put(base + "/draft", { revision: draft?.revision ?? 0, rules: rs, ...(scope && members != null ? { members_can_reach: members } : {}) });
  const reset = { edit: "", copy: "", new: "", from: "", to: "", device: "", check: "", network: "", route: "" };
  function navigate(fields: Record<string, string>, replace = false) {
    setErr(null);
    say("");
    canUndo(false);
    setPending(false);
    change({ ...reset, ...fields }, replace);
    document.querySelector(".page")?.scrollTo(0, 0);
  }
  async function run(fn: () => Promise<unknown>, message: string, go: Record<string, string> = {}) {
    if (saving) return;
    save(true);
    setErr(null);
    say("");
    canUndo(false);
    try {
      const r = await fn();
      if (initial || Object.keys(go).length) navigate(go, true);
      setPending(isPending(r));
      if (!isPending(r)) say(message);
      rules.reload();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      save(false);
    }
  }
  const startDraft = () => run(() => saveDraft(draftRules(shownRules ?? []), net?.members_can_reach), "", { view: "draft" });
  /** Goes back to the version before the newest change, without asking about it again. */
  const undo = () => run(async () => {
    const [last, before] = (await api.get<RuleSet>(base)).versions;
    if (!last?.live || !before) throw new Error("The rules have changed again. Choose a version under History.");
    const { over } = await api.get<RuleSetReview>(base + "/versions/" + before.number + "/review");
    return api.post(base + "/versions/" + before.number + "/restore", { over, anyway: true, note: "Undo" });
  }, "Undone: the rules are as they were before.");
  const applied = (r: unknown) => {
    navigate({ view: "" }, true);
    setPending(isPending(r));
    if (!isPending(r)) { say(version ? "Version " + version + " applies again." : "Draft published."); canUndo(true); }
    rules.reload();
  };
  const asks = (w: When | null | undefined) => (w ? describeWhen(w, netName) : "");
  const visible = (rules.data ?? []).filter((r) => {
    const keys = [...r.src, ...r.dst];
    return (
      (!path || policyPath(r.dst, objects) === path) &&
      (!status || r.status === status || r.action === status || (status === "hint" && !!hints[r.id])) &&
      [r.name, ...keys, ...keys.map(objects.describe), ...r.ports, ...r.ports.map(objects.service), asks(sourceWhen(r)), asks(r.dst_when)]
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
    if (drafting) return void run(() => saveDraft(draftRules(draft?.rules ?? []), on), "Saved in the draft.");
    if (!on && !(await confirmAction({
      title: "Stop members reaching each other?",
      body: "Members of this network can then reach each other only where a rule allows it.",
      action: "Turn off", danger: true,
    }))) return;
    run(() => api.put("/networks/" + net.network_id + "/firewall/default", { members_can_reach: on }),
      on ? "Members can now reach each other." : "Members no longer reach each other by default.");
  };
  // global rules decide in a network too, whatever its own rules say
  const inherited = !drafting && scope && whole?.inherited && all.data ? all.data.filter((r) => whole.inherited!.includes(r.id)) : null;
  const wideOpen = (inherited ?? []).filter((r) => r.status === "active" && r.action === "allow" && r.ports.includes("any"));
  const row = (r: Rule, builtin = false, global = false) => (
    <tr key={r.id} className={builtin ? "builtin" : undefined}>
      <td data-sort={r.name}>
        <strong>{r.name}</strong>
        <small>{builtin ? "Default of this network" : policyPath(r.dst, objects)}</small>
        <Badge kind={STATUS[r.status]?.[0] ?? ""}>{STATUS[r.status]?.[1] ?? r.status}</Badge>
        {wrong.has(r.id) && <small className="bad">{wrong.get(r.id)}</small>}
        {!global && hints[r.id]?.map((h) => <small key={h.kind + ("side" in h ? h.side : "")} className="hint">{hintText(h)}</small>)}
      </td>
      <td data-sort={r.src.map(objects.describe).join(", ")}><Chips values={r.src} objects={objects} /></td>
      <td data-sort={r.dst.map(objects.describe).join(", ")}><Chips values={r.dst} objects={objects} /></td>
      <td>{r.ports.map((k) => k === "any" && r.action === "allow" && !builtin
        ? <span key={k} title="Every port and protocol is open. Name the services this rule needs."><Badge kind="pending">All services</Badge></span>
        : <div title={k.startsWith("object:") ? objects.expand([k]).join(", ") : k} key={k}>{objects.service(k)}</div>)}</td>
      <td>
        {r.schedule ? describeSchedule(r) : r.valid_from || r.valid_until ? "Fixed dates" : "Always"}
        {r.valid_from && <small>From {when(r.valid_from)}</small>}
        {r.valid_until && <small>Until {when(r.valid_until)}</small>}
        <RuleEnd rule={r} canExtend={canEdit && !saving && !drafting && !global} run={(f) => run(f, "Rule extended.")} />
        {sourceWhen(r) && <small>Source: {asks(sourceWhen(r))}</small>}
        {r.dst_when && <small>Destination: {asks(r.dst_when)}</small>}
        {r.remediation && <small>Open while quarantined</small>}
        {r.requestable && <small>Request up to {r.max_request_minutes} min</small>}
        {r.mfa_max_age_minutes != null && <small>MFA within {minutesText(r.mfa_max_age_minutes)}</small>}
      </td>
      <td data-sort={r.action}>{actionBadge(r.action)}{r.log && <small>Logged</small>}</td>
      {drafting ? <td>{builtin ? net && net.members_can_reach !== reach && changeBadge("changed") : changed.has(r.id) && changeBadge(changed.get(r.id)!)}</td>
        : <td className="num" data-sort={r.hits}>{hitText(r.hits, r.last_hit_at)}</td>}
      {canEdit && (
        <td>
          {global ? <a href={"/policy?edit=" + r.id}>Edit global rule</a> : builtin ? (
            <label className="check" title="Members can reach each other">
              <input type="checkbox" aria-label="Members can reach each other" checked={reach} disabled={saving}
                onChange={(e) => setDefault(e.target.checked)} />
              {reach ? "On" : "Off"}
            </label>
          ) : (
            <div className="pf-manage">
              <button className="link" disabled={saving} onClick={() => navigate({ edit: r.id })}>Edit</button>
              <button className="link" disabled={saving} onClick={() => navigate({ copy: r.id })}>Clone</button>
              <button className="link" disabled={saving} onClick={() =>
                drafting ? run(() => saveDraft(draftRules(draft!.rules).filter((x) => x.id !== r.id), draft!.members_can_reach), "“" + r.name + "” is left out of the draft.")
                : confirmAction({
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
  const nothing = rules.data && !rules.data.length && !net && !drafting;
  const setName = scope ? "rules of " + netName(scope) : "global rules";
  const hinted = (rules.data ?? []).filter((r) => hints[r.id]).length;
  // templates and versions fill the page in place of the list, as the rule form does
  const face = !canEdit && (drafting || version || view === "templates") ? "" : view;
  return (
    <Page
      title={initial ? (editing ? "Edit rule" : "New rule")
        : face === "draft" ? "Draft of the " + setName
        : face === "review" ? "Review the draft"
        : face === "history" ? "History of the " + setName
        : face === "templates" ? "Start from a template"
        : version ? "Go back to version " + version
        : network ? "Firewall rules" : scope ? "Rules of " + netName(scope) : "Global rules"}
      actions={
        initial ? (
          <button type="button" className="ghost" disabled={saving} onClick={back}>
            {drafting ? "Back to the draft" : "All rules"}
          </button>
        ) : face && face !== "draft" ? (
          <button type="button" className="ghost" disabled={saving} onClick={() => navigate({ view: face === "review" ? "draft" : version ? "history" : "" })}>
            {face === "review" ? "Back to the draft" : version ? "All versions" : "All rules"}
          </button>
        ) : (
          <>
            {!drafting && <button className="ghost" onClick={() => navigate({ view: "history" })}>History</button>}
            {canEdit && <>
              <button className="ghost" disabled={saving} onClick={() => navigate({ view: "templates" })}>From template</button>
              {!drafting && (draft
                ? <button className="ghost" onClick={() => navigate({ view: "draft" })}>Open draft</button>
                : <button className="ghost" disabled={saving || !shownRules || !whole} onClick={startDraft}>Edit as draft</button>)}
              {(!drafting || draft) && <button disabled={saving} onClick={create}>+ Create rule</button>}
            </>}
          </>
        )
      }
    >
      <div className="pf">
        <Err msg={rules.error || objects.errors || checks.error} />
        <PendingNote show={pending} />
        {notice && (
          <div role="status" className="ok">
            {notice}{" "}
            {undoable && <button className="link" disabled={saving} onClick={undo}>Undo</button>}
          </div>
        )}
        {initial && objects.busy ? (
          <p className="empty">Loading…</p>
        ) : initial ? (
          <RuleForm
            key={params.toString()}
            initial={initial}
            objects={objects}
            checks={checks.data ?? []}
            ruleId={editing}
            busy={saving}
            error={err}
            cancel={back}
            draft={drafting}
            scenario={(body) => {
              if (!drafting) return { kind: "rule", rule: body, id: editing };
              const { rules: rs, at } = withRule(body, editing);
              return { kind: "set", ...(scope ? { network: scope, members_can_reach: draft?.members_can_reach } : {}), rules: rs, focus: at };
            }}
            submit={(body) =>
              drafting ? run(() => saveDraft(withRule(body, editing).rules, draft?.members_can_reach), "Saved in the draft.") : run(
                () => (editing ? api.put("/rules/" + editing, body)
                  : body.network ? api.post("/networks/" + body.network + "/firewall/rules", body)
                  : api.post("/firewall/global/rules", body)),
                editing ? "Rule updated." : "Rule created.",
              )
            }
          />
        ) : editing || copying ? (
          <div className="empty">
            {(drafting ? whole : all.data) ? "Rule unavailable." : "Loading rule…"}{" "}
            <button className="link" onClick={back}>
              All rules
            </button>
          </div>
        ) : face === "templates" ? (
          <>
            <Err msg={err} />
            <Templates scope={scope} objects={objects} busy={saving || !whole || (!draft && !shownRules)} cancel={() => navigate({ view: draft ? "draft" : "" })}
              add={(made, members) => run(
                () => saveDraft([...draftRules(draft?.rules ?? shownRules ?? []), ...made.map((rule) => ({ rule }))], members ?? draft?.members_can_reach ?? net?.members_can_reach),
                "Added to the draft. Nothing applies until you publish it.", { view: "draft" })} />
          </>
        ) : face === "history" ? (
          whole ? <History set={whole} open={canEdit ? (n) => navigate({ view: "version-" + n }) : undefined} /> : <p className="empty">Loading…</p>
        ) : face === "review" || (version && canEdit) ? (
          <Review key={face} base={base + (version ? "/versions/" + version : "/draft")} restore={version || undefined} objects={objects}
            done={applied} cancel={() => navigate({ view: version ? "history" : "draft" })} />
        ) : face === "draft" && !draft ? (
          whole ? <Empty title="There is no draft" action={<button onClick={() => navigate({ view: "" })}>All rules</button>}>It was published or discarded.</Empty> : <p className="empty">Loading…</p>
        ) : (
          <>
            <Err msg={err} />
            {draft && (face === "draft" ? (
              <div className="draft-bar" role="note">
                <div>
                  <strong>Nothing here applies until you publish it.</strong>{" "}
                  {draft.changes.length ? draft.changes.length + (draft.changes.length === 1 ? " rule differs" : " rules differ") : "No rule differs yet"}
                  {draft.changes.some((c) => c.kind === "removed") && <> · Removed: {draft.changes.filter((c) => c.kind === "removed").map((c) => c.name).join(", ")}</>}
                  {" "}· Saved by {draft.updated_by} {ago(draft.updated_at)}
                  {draft.stale && <small className="bad">The rules that apply changed after this draft was started. Publishing replaces them; the review shows every difference.</small>}
                </div>
                <div className="row">
                  <button disabled={saving} onClick={() => navigate({ view: "review" })}>Review and publish</button>
                  <button className="ghost" disabled={saving} onClick={() => navigate({ view: "" })}>Rules that apply</button>
                  <button className="ghost danger" disabled={saving} onClick={() => confirmAction({
                    title: "Discard this draft?", body: "Its changes are lost. The rules that apply stay as they are.", action: "Discard draft", danger: true,
                  }).then((ok) => { if (ok) run(() => api.del(base + "/draft"), "Draft discarded.", { view: "" }); })}>Discard</button>
                </div>
              </div>
            ) : (
              <div className="draft-bar" role="note">
                <div>A draft of these rules by {draft.updated_by}, saved {ago(draft.updated_at)}, is not published yet. The list below is what applies now.</div>
              </div>
            ))}
            {!network && !drafting && (
              <Toolbar>
                <select aria-label="Rule set" value={scope} onChange={(e) => change({ ...reset, view: "", set: e.target.value, ruleSearch: "", rulePath: "", ruleStatus: "" }, true)}>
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
                    <option value="hint">With a hint</option>
                  </select>
                </Toolbar>
                <div className="line small muted">
                  <span>
                    {visible.length} of {rules.data?.length ?? 0} rules{scope ? " in " + netName(scope) : " for all networks"}
                    {!!hinted && status !== "hint" && <> · <button className="link" onClick={() => filter("hint")}>{hinted} with a hint</button></>}
                  </span>
                  <span>{net ? (reach ? "Members can reach each other, then default deny" : "Default deny") : "Default deny, except where a network lets its members reach each other"}{!!inherited?.length && <> · <a href="#inherited">{inherited.length} global {inherited.length === 1 ? "rule also applies" : "rules also apply"}</a></>} · Deny and isolation take precedence over allow · Sorting this view never changes saved rules or their precedence</span>
                </div>
                {!drafting && <FirewallCaveat hits={hits.data} />}
                {!scope && !drafting && hits.data && <p className="caveat">Connections no rule allowed: {hitText(hits.data.default_deny.hits, hits.data.default_deny.last_hit_at)} · <a href="/monitor?tab=flows&action=deny">See them in the flow log</a></p>}
                <RecordTable id="firewall" label="Firewall rules" external filters={["ruleSearch","rulePath","ruleStatus"]} className="policies" empty="">
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Source</th>
                        <th>Destination</th>
                        <th>Service</th>
                        <th>Schedule &amp; conditions</th>
                        <th>Action</th>
                        {drafting ? <th>Change</th> : <th className="num">Hits</th>}
                        {canEdit && <th>Manage</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {net && row({ ...BUILTIN, ...net.default_rule, ...(drafting ? { enabled: reach, status: reach ? "active" : "disabled" } : {}) }, true)}
                      {visible.map((r) => row(r))}
                    </tbody>
                  </RecordTable>
                {!visible.length && (
                  <div className="empty">{rules.data ? (rules.data.length ? "No matching rules." : "No rules of its own yet.") : "Loading rules…"}</div>
                )}
                {inherited && <section id="inherited" aria-label="Global rules that also apply here">
                  <h2 className="sub-title">Global rules that also apply here</h2>
                  <p className="muted small">{inherited.length ? "These cover members of this network too. They count together with the rules above, and are changed under Policy."
                    : "No global rule covers members of this network."}</p>
                  {wideOpen.map((r) => <p key={r.id} className="note warn">“{r.name}” opens every service between the devices it names, not only what its name or this network’s own rules suggest.</p>)}
                  {!!inherited.length && <RecordTable id="global-rules" label="Inherited rules" className="policies">
                    <thead><tr><th>Rule</th><th>Source</th><th>Destination</th><th>Service</th><th>Schedule &amp; conditions</th><th>Action</th><th className="num">Hits</th>{canEdit && <th>Manage</th>}</tr></thead>
                    <tbody>{inherited.map((r) => row(r, false, true))}</tbody>
                  </RecordTable>}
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
  /** Saved into the draft of its rule set rather than applied. */
  draft: boolean;
  /** What the preview compares for the rule as it stands. */
  scenario: (body: RuleBody) => object;
  cancel: () => void;
  submit: (body: RuleBody) => void;
}) {
  const { objects, checks } = props;
  const [d, setDraft] = useState(props.initial);
  const [path, via] = useState(policyPath(splitList(d.dst), objects));
  const [savedMesh, rememberMesh] = useState("");
  const [savedSubnet, rememberSubnet] = useState("");
  const [times, toggleTimes] = useState(!!(d.scheduled || d.from || d.until));
  const set = (p: Partial<Draft>) => setDraft({ ...d, ...p });
  const isolate = d.action === "isolate";
  const allow = d.action === "allow";
  const deny = d.action === "deny";
  const setName = d.network ? objects.networks.find((n) => n.id === d.network)?.name ?? d.network : "";
  const body = toBody({ ...d, name: d.name.trim() }, objects);
  // subnets as chosen, reusable lists of them included, and the subnets that makes
  const chosen = body.dst.filter(objects.subnet);
  const routed = objects.expand(chosen).map((v) => v.replace(/^net:/, ""));
  const mesh = body.dst.filter((v) => !objects.subnet(v));
  const matched = objects.routes.filter((r) => routed.some((c) => coversRoute(c, r.cidr)));
  const missing = routed.filter(
    (c) => !matched.some((r) => r.state === "Ready" && coversRoute(c, r.cidr) && (c !== "0.0.0.0/0" || r.cidr === c)),
  );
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
                    : allow && (whenProblem(body.src_when ?? null) || whenProblem(body.dst_when ?? null))
                      ? whenProblem(body.src_when ?? null) || whenProblem(body.dst_when ?? null)
                      : allow && d.mfaFresh && (d.mfaHours * 60 < 5 || d.mfaHours > 720)
                        ? "MFA must be within 5 minutes to 30 days."
                        : allow && d.requestable && (d.maxMinutes < 5 || d.maxMinutes > 10080)
                          ? "Set the request duration from 5 to 10,080 minutes."
                          : "";
  const overview = (values: string[]) => values.map(objects.describe).join(", ") || "Select an object";
  const advanced = Number(d.mfaFresh) + Number(d.remediation) + Number(d.requestable);
  const asked = countWhen(body.src_when ?? null) + countWhen(body.dst_when ?? null);
  const netName = (id: string) => objects.networks.find((n) => n.id === id)?.name ?? id;
  const versions = [...new Set(objects.peers.map((p) => p.client_version).filter(Boolean))].sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
  const known = { network: d.network, networks: objects.networks, checks, versions };
  const summary = d.scheduled ? "Weekly schedule" : d.from || d.until ? "Fixed dates" : "Always";
  const net = body.src.find((s) => s.startsWith("network:"))?.slice(8);
  const swapPath = (next: string) => {
    if (next === path) return;
    const subnets = chosen.filter((v) => v !== exitNet).join(", ");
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
                change={(v) => set({ dst: [...v, ...chosen].join(", ") })}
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
                values={chosen}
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
              <Services values={body.ports} change={(v) => set({ ports: v.join(", ") })} objects={objects} />
            )}
          </div>
        </section>
        {allow && <section className="card flush" aria-label="Device conditions">
          <header>
            <Icon name="posture" size={18} />
            <h2>Device conditions</h2>
          </header>
          <div className="pf-row">
            <span>Source</span>
            <Conditions side="Source" value={d.srcWhen} change={(srcWhen) => set({ srcWhen })} {...known} />
          </div>
          {routed.length ? (
            !!d.dstWhen && <div className="pf-row"><span>Destination</span><small>A subnet has no health to ask about, so the destination conditions are left out.</small></div>
          ) : (
            <div className="pf-row">
              <span>Destination</span>
              <Conditions side="Destination" value={d.dstWhen} change={(dstWhen) => set({ dstWhen })} {...known} />
            </div>
          )}
          <datalist id="client-versions">{versions.map((v) => <option key={v} value={v} />)}</datalist>
          <div className="pf-row"><span /><small>A device that does not meet these, or that the controller knows too little about, is left out of the rule. {d.network
            ? "Health is judged by the profile this network requires."
            : "Health is judged by the profiles its networks require."}</small></div>
        </section>}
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
                  props.initial.requestable ||
                  props.initial.remediation ||
                  props.initial.mfaFresh
                )
              }
            >
              <summary>
                MFA, requests and quarantine <span>{advanced ? advanced + " selected" : "Optional"}</span>
              </summary>
              <div className="pf-extra">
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
                {isolate ? "All services" : body.ports.map(objects.service).join(", ") || "Select a service"}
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
                <strong>{asked + advanced || "None"}</strong>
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
            live
            net={netName}
            title={props.draft ? "If you publish the draft with this" : undefined}
            scenario={props.scenario(body)}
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
                {props.busy ? "Saving…" : props.draft ? "Save in draft" : props.ruleId ? "Save changes" : "Create rule"}
              </button>
            </div>
          </div>
        </section>
      </aside>
    </form>
  );
}
