// What needs someone's attention now, gathered once: devices waiting or cut off, rules and the trial about to
// end. Each entry says what it is and links to where it is dealt with.
import { ReactNode, useEffect, useState } from "react";
import { api, can, Device, Me, Rule, UpkeepItem, when } from "./api";
import { act, Badge, confirmAction, Err, useLoad } from "./ui";
import { useLive } from "./live";
import { usePending } from "./pending";
import { ruleBody } from "./pages/Conditions";
import { UPKEEP } from "./words";

const DAY = 86400;
/** Rules and device access are announced a week before they end, the trial two weeks. */
const RULE_NOTICE = 7 * DAY;
const PLAN_NOTICE = 14 * DAY;

/** "in 3 h", "in 5 days"; "now" once it has passed. */
export function until(t: number, now = Date.now() / 1000): string {
  const s = t - now;
  if (s <= 0) return "now";
  if (s < 3600) return "in " + Math.max(1, Math.round(s / 60)) + " min";
  if (s < 2 * DAY) return "in " + Math.round(s / 3600) + " h";
  return "in " + Math.floor(s / DAY) + " days";
}

/** Whether a rule that applies now stops within a week. */
export const endsSoon = (r: Rule, now = Date.now() / 1000) =>
  r.enabled && !!r.valid_until && r.valid_until > now && r.valid_until - now <= RULE_NOTICE;

/** Moves a rule's end a week further, leaving the rest of it as it is. */
export const extendRule = (r: Rule) =>
  api.put("/rules/" + r.id, { ...ruleBody(r), valid_until: (r.valid_until ?? Date.now() / 1000) + 7 * DAY });

/** When a rule ends, how soon, and a button to give it another week. */
export function RuleEnd({ rule, canExtend, run }: { rule: Rule; canExtend: boolean; run: (f: () => Promise<unknown>) => void }) {
  if (!endsSoon(rule)) return null;
  const last = rule.valid_until! - Date.now() / 1000 <= DAY;
  return (
    <div className="rule-end">
      <Badge kind={last ? "revoked" : "pending"}>Ends {until(rule.valid_until!)}</Badge>
      {canExtend && <button type="button" className="link" onClick={async () => {
        if (await confirmAction({ title: "Keep “" + rule.name + "” for another 7 days?",
          body: "It would end " + when(rule.valid_until! + 7 * DAY) + " instead of " + when(rule.valid_until) + ". Nothing else about the rule changes.", action: "Extend 7 days" }))
          run(() => extendRule(rule));
      }}>Extend 7 days</button>}
    </div>
  );
}

type Entry = { id: string; tone: "revoked" | "pending"; tag: string; body: ReactNode };
type Plan = { directory?: { plan?: string; until?: number }; core?: { available: boolean; version: string } };

const deviceLinks = (list: Device[], tab: string) =>
  list.slice(0, 6).map((d, i) => <span key={d.id}>{i > 0 && ", "}<a href={"/devices?device=" + d.id + "&tab=" + tab}>{d.name}</a></span>);
const more = (n: number) => (n > 6 ? <> and {n - 6} more</> : null);

/** The entries for this person, newest facts first; `null` until the devices are known. */
export function useAttention(me: Me) {
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const rules = useLoad(() => api.get<Rule[]>("/rules"));
  // the appliance's plan is for owners only; elsewhere there is simply no plan to warn about
  const plan = useLoad(() => (can(me, "admins") ? api.get<Plan>("/v1/appliance/maintenance").catch(() => ({}) as Plan) : Promise.resolve({} as Plan)));
  // how the machine is doing; elsewhere than on an appliance there is nothing to say
  const machine = useLoad(() => api.get<{ upkeep?: UpkeepItem[] }>("/v1/appliance").catch(() => ({}) as { upkeep?: UpkeepItem[] }));
  const { counts, reload: recount } = usePending();
  const reload = () => { devices.reload(); rules.reload(); plan.reload(); machine.reload(); recount(); };
  useLive(["device_online", "device_offline", "approval_pending", "health_changed", "policy_changed"], reload);
  // time alone brings a rule or the trial closer to its end, and no event says how the machine is
  const [, tick] = useState(0);
  const again = machine.reload;
  useEffect(() => { const t = setInterval(() => { tick((n) => n + 1); again(); }, 60000); return () => clearInterval(t); }, [again]);
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, reload);

  const entries: Entry[] = [];
  const all = (devices.data ?? []).filter((d) => d.state !== "revoked");
  const ends = plan.data?.directory?.until;
  const now = Date.now() / 1000;
  if (ends && ends - now <= PLAN_NOTICE) {
    const trial = plan.data?.directory?.plan === "Trial";
    entries.push({ id: "plan", tone: ends - now <= 3 * DAY ? "revoked" : "pending", tag: ends > now ? "Ends " + until(ends) : "Expired",
      body: <>{trial ? "The trial license" : "The license"} {ends > now ? "ends " + when(ends) : "ended " + when(ends)}. Cloud discovery, remote connections and update checks {ends > now ? "then pause" : "are paused"}; the console and local access keep working. <a href="/system?tab=cloud&section=license">License</a></> });
  }
  // what the appliance cannot tell is worth a look when it says nothing at all; owners see the license above
  const upkeep = (machine.data?.upkeep ?? []).filter((i) => i.state === "warning" || i.state === "critical" || i.id === "report")
    .filter((i) => i.id !== "license" || !entries.length);
  for (const i of upkeep) entries.push({ id: "upkeep-" + i.id + i.text, tone: i.state === "critical" ? "revoked" : "pending",
    tag: i.state === "unknown" ? i.name + ": " + UPKEEP.unknown[1].toLowerCase() : i.name, body: <>{i.text} <a href={i.id === "update" ? i.link : "/system?tab=appliance&section=upkeep"}>What to do</a></> });
  if (!me.mfa_required && me.role) entries.push({ id: "mfa", tone: "pending", tag: "MFA is off",
    body: <>Anyone who learns a console password can sign in with it alone. <a href="/system?tab=signin&section=console-signin">Turn MFA on</a> before real use.</> });
  const quarantined = all.filter((d) => d.quarantine);
  if (quarantined.length) entries.push({ id: "quarantine", tone: "revoked", tag: quarantined.length + " quarantined",
    body: <>{deviceLinks(quarantined, "health")}{more(quarantined.length)}</> });
  const limited = all.filter((d) => !d.quarantine && d.limited_by.length);
  if (limited.length) entries.push({ id: "limited", tone: "revoked", tag: limited.length + " with limited access",
    body: <>{deviceLinks(limited, "health")}{more(limited.length)}: failing {[...new Set(limited.flatMap((d) => d.limited_by))].join(", ")}</> });
  const over = all.filter((d) => d.access_ended);
  if (over.length) entries.push({ id: "access-ended", tone: "revoked", tag: "Access ended",
    body: <>{deviceLinks(over, "settings")}{more(over.length)}: {over.length === 1 ? "it reaches" : "they reach"} nothing until renewed</> });
  const ending = all.filter((d) => d.state === "approved" && !d.access_ended && d.access_until && d.access_until - now <= RULE_NOTICE);
  if (ending.length) entries.push({ id: "access-ending", tone: "pending", tag: "Access ends " + until(Math.min(...ending.map((d) => d.access_until!))),
    body: <>{deviceLinks(ending, "settings")}{more(ending.length)}</> });
  const pending = all.filter((d) => d.state === "pending");
  if (pending.length) entries.push({ id: "pending", tone: "pending", tag: pending.length + " waiting for approval",
    body: <>{deviceLinks(pending, "overview")}{more(pending.length)}. <a href="/devices?tab=approvals">Review</a></> });
  const routes = all.filter((d) => d.state === "approved" && d.advertised_routes.some((r) => !d.approved_routes.includes(r)));
  if (routes.length) entries.push({ id: "routes", tone: "pending", tag: "Routes waiting",
    body: <>{deviceLinks(routes, "access")}{more(routes.length)}. <a href="/devices?tab=approvals">Review</a></> });
  const waits: [string, number, string, string, string][] = [
    ["members", counts?.members ?? 0, "waiting to join", counts?.members === 1 ? "A device asks to join a network." : "Devices ask to join a network.", "/devices?tab=approvals"],
    ["requests", counts?.requests ?? 0, "access " + (counts?.requests === 1 ? "request" : "requests"), "Someone asks for time-limited access.", "/users?tab=requests"],
    ["changes", counts?.changes ?? 0, "pending " + (counts?.changes === 1 ? "change" : "changes"), "A second administrator has to approve before it applies.", "/policy?tab=changes"],
  ];
  for (const [id, n, tag, text, href] of waits)
    if (n) entries.push({ id, tone: "pending", tag: n + " " + tag, body: <>{text} <a href={href}>Review</a></> });
  if (plan.data?.core?.available && !upkeep.some((i) => i.id === "update")) entries.push({ id: "update", tone: "pending", tag: "Update ready",
    body: <>ZenTrust {plan.data.core.version} is available for this controller. <a href="/system?tab=updates">Updates</a></> });
  for (const r of (rules.data ?? []).filter((r) => endsSoon(r)).sort((a, b) => a.valid_until! - b.valid_until!))
    entries.push({ id: r.id, tone: "pending", tag: "Rule",
      body: <><a href={can(me, "rules") ? "/policy?edit=" + r.id : "/policy"}>{r.name}</a> <RuleEnd rule={r} canExtend={can(me, "rules")} run={run} /></> });
  return { entries: devices.data ? entries : null, error: err ?? devices.error ?? rules.error, reload };
}

export function Attention({ me }: { me: Me }) {
  const { entries, error } = useAttention(me);
  return (
    <section className="card" aria-label="Needs attention">
      <h2>Needs attention</h2>
      <Err msg={error} />
      {entries && (entries.length ? <ul className="attention">{entries.map((e) =>
        <li key={e.id}><Badge kind={e.tone}>{e.tag}</Badge> {e.body}</li>)}</ul>
        : <p className="muted">Nothing needs attention.</p>)}
    </section>
  );
}
