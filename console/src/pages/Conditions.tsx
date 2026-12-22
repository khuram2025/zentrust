// What a rule asks of the devices on one side of it: the editor, the words, and one form for conditions
// written before rules had them on both sides (least health and required checks of the source).
import { Rule, RuleBody, When, minutesText, PostureCheck } from "../api";
import { HEALTH } from "../words";

type Group = { all: When[] } | { any: When[] };
type Kind = "health" | "posture" | "os" | "client" | "checked_in";
export type Least = "healthy" | "at_risk";

const OS: Record<string, string> = { windows: "Windows", linux: "Linux", macos: "macOS", other: "another system" };
export const osName = (p: string) => OS[p] ?? p;
const LEAST: Record<Least, string> = { healthy: "Healthy only", at_risk: "Healthy or at risk" };
const LABEL: Record<Kind, string> = {
  health: "Health", posture: "Health check", os: "System", client: "Client version", checked_in: "Last check-in",
};
const isGroup = (w: When): w is Group => "all" in w || "any" in w;
const members = (g: Group) => ("all" in g ? g.all : g.any);
const group = (all: boolean, of: When[]): Group => (all ? { all: of } : { any: of });

/** A rule as it is saved, without what the controller adds when it lists rules. */
export function ruleBody(r: Rule): RuleBody {
  const { id: _i, status: _s, hits: _h, last_hit_at: _l, builtin: _b, ...body } = r;
  return body;
}

/** Everything a rule asks of its sources, as one condition. */
export function sourceWhen(r: RuleBody): When | null {
  const earlier: When[] = [
    ...(r.min_health ? [{ health: { least: r.min_health } }] : []),
    ...r.require_posture.map((check) => ({ posture: { check } })),
  ];
  const own = r.src_when ? (isGroup(r.src_when) ? r.src_when : { all: [r.src_when] }) : null;
  if (!earlier.length) return own;
  return { all: [...earlier, ...(own ? ("all" in own ? own.all : [own]) : [])] };
}

const isHealth = (w: When, network: string, section: string | null | undefined) =>
  "health" in w && (w.health.network ?? section) === network;
const mentionsHealth = (w: When): boolean => (isGroup(w) ? members(w).some(mentionsHealth) : "health" in w);

/** The least health a rule asks of its sources in a network: "" for none, null when it is part of something more. */
export function leastOf(r: RuleBody, network: string): Least | "" | null {
  const w = sourceWhen(r);
  if (!w || !mentionsHealth(w)) return "";
  if (!("all" in w)) return "any" in w && w.any.length === 1 && isHealth(w.any[0], network, r.network) ? (w.any[0] as { health: { least: Least } }).health.least : null;
  const here = w.all.filter((x) => isHealth(x, network, r.network));
  const rest = w.all.filter((x) => !here.includes(x));
  return here.length === 1 && !rest.some(mentionsHealth) ? (here[0] as { health: { least: Least } }).health.least : null;
}

/** The rule asking its sources for this health in its own network, and otherwise what it asked before. */
export function withLeast(r: RuleBody, least: Least | ""): RuleBody {
  const w = sourceWhen(r);
  const others = !w ? [] : "all" in w ? w.all.filter((x) => !isHealth(x, r.network ?? "", r.network)) : mentionsHealth(w) ? [] : [w];
  const all: When[] = [...(least ? [{ health: { least } }] : []), ...others];
  return { ...r, min_health: null, require_posture: [], src_when: all.length ? { all } : null };
}

/** A condition in words, such as "healthy, on Windows and client 0.0.54 or later". */
export function describeWhen(w: When, net: (id: string) => string): string {
  if ("all" in w || "any" in w) {
    const all = "all" in w;
    return members(w).map((x) => (isGroup(x) && members(x).length > 1 ? "(" + describeWhen(x, net) + ")" : describeWhen(x, net))).join(all ? " and " : " or ");
  }
  if ("health" in w) return (w.health.least === "healthy" ? HEALTH.healthy[1].toLowerCase() : "healthy or at risk") + (w.health.network ? " in " + net(w.health.network) : "");
  if ("posture" in w) return "passes " + w.posture.check;
  if ("os" in w) return "runs " + w.os.platforms.map(osName).join(" or ");
  if ("client" in w) return "client " + w.client.at_least + " or later";
  return "checked in within " + minutesText(w.checked_in.within_minutes);
}

export const countWhen = (w: When | null): number => (!w ? 0 : isGroup(w) ? members(w).reduce((n, x) => n + countWhen(x), 0) : 1);

/** What still has to be filled in, or "". */
export function whenProblem(w: When | null): string {
  if (!w) return "";
  if (countWhen(w) > 16) return "Use at most 16 conditions on each side.";
  if (isGroup(w)) return members(w).length ? members(w).map(whenProblem).find(Boolean) ?? "" : "Add a condition to the empty group, or remove it.";
  if ("posture" in w) return w.posture.check ? "" : "Choose a health check.";
  if ("os" in w) return w.os.platforms.length ? "" : "Choose at least one system.";
  if ("client" in w) return /^\d{1,6}(\.\d{1,6}){0,3}$/.test(w.client.at_least) ? "" : "Enter a client version, such as 0.0.54.";
  return "";
}

const SPANS = [15, 60, 480, 1440, 10080, 43200];

function fresh(kind: Kind, checks: PostureCheck[], version: string): When {
  switch (kind) {
    case "health": return { health: { least: "healthy" } };
    case "posture": return { posture: { check: checks.length === 1 ? checks[0].name : "" } };
    case "os": return { os: { platforms: ["windows"] } };
    case "client": return { client: { at_least: version } };
    case "checked_in": return { checked_in: { within_minutes: 60 } };
  }
}

type Known = {
  /** The rule's network; in a global rule health can name one. */
  network: string | null;
  networks: { id: string; name: string }[];
  checks: PostureCheck[];
  /** Client versions in use, newest first. */
  versions: string[];
};

function Test({ w, change, known }: { w: When; change: (w: When) => void; known: Known }) {
  if ("health" in w) return <>
    <select aria-label="Least health" value={w.health.least} onChange={(e) => change({ health: { ...w.health, least: e.target.value as Least } })}>
      {Object.entries(LEAST).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
    </select>
    {!known.network && <select aria-label="Health in network" value={w.health.network ?? ""} onChange={(e) => change({ health: { least: w.health.least, ...(e.target.value ? { network: e.target.value } : {}) } })}>
      <option value="">in every network that judges it</option>
      {known.networks.map((n) => <option key={n.id} value={n.id}>in {n.name}</option>)}
      {w.health.network && !known.networks.some((n) => n.id === w.health.network) && <option value={w.health.network}>in {w.health.network} (deleted)</option>}
    </select>}
  </>;
  if ("posture" in w) return <select aria-label="Check to pass" value={w.posture.check} onChange={(e) => change({ posture: { check: e.target.value } })}>
    <option value="">Choose a check</option>
    {known.checks.map((c) => <option key={c.name} value={c.name}>{c.name}</option>)}
    {w.posture.check && !known.checks.some((c) => c.name === w.posture.check) && <option value={w.posture.check}>{w.posture.check} (unavailable)</option>}
  </select>;
  if ("os" in w) return <span className="row wrap">{["windows", "linux", "macos"].map((p) => (
    <label key={p} className="check"><input type="checkbox" checked={w.os.platforms.includes(p)}
      onChange={(e) => change({ os: { platforms: e.target.checked ? [...w.os.platforms, p] : w.os.platforms.filter((x) => x !== p) } })} /> {osName(p)}</label>
  ))}</span>;
  if ("client" in w) return <>
    <input aria-label="Oldest client version" list="client-versions" value={w.client.at_least} placeholder="0.0.54" onChange={(e) => change({ client: { at_least: e.target.value.trim() } })} />
    <span className="muted">or later</span>
  </>;
  if ("checked_in" in w) {
    const m = w.checked_in.within_minutes;
    return <select aria-label="Checked in within" value={m} onChange={(e) => change({ checked_in: { within_minutes: Number(e.target.value) } })}>
      {[...new Set([...SPANS, m])].sort((a, b) => a - b).map((x) => <option key={x} value={x}>within {minutesText(x)}</option>)}
    </select>;
  }
  return null;
}

function GroupBox({ g, change, known, side, nested }: { g: Group; change: (g: Group | null) => void; known: Known; side: string; nested?: boolean }) {
  const of = members(g), all = "all" in g;
  const set = (next: When[]) => change(next.length || nested ? group(all, next) : null);
  return (
    <div className={nested ? "when when-in" : "when"} role="group" aria-label={nested ? "Group of conditions" : side + " conditions"}>
      {(of.length > 1 || nested) && <div className="when-line">
        <select aria-label={nested ? "Match in this group" : "Match"} value={all ? "all" : "any"} onChange={(e) => change(group(e.target.value === "all", of))}>
          <option value="all">All of these</option>
          <option value="any">Any of these</option>
        </select>
        {nested && <button type="button" className="link when-end" onClick={() => change(null)}>Remove group</button>}
      </div>}
      {of.map((w, i) => {
        const put = (x: When | null) => set(x ? of.map((y, j) => (j === i ? x : y)) : of.filter((_, j) => j !== i));
        if (isGroup(w)) return <GroupBox key={i} nested g={w} change={put} known={known} side={side} />;
        const kind = Object.keys(w)[0] as Kind;
        return (
          <div className="when-line" key={i}>
            <span className="when-kind">{LABEL[kind]}</span>
            <Test w={w} change={put} known={known} />
            <button type="button" className="link when-end" aria-label={"Remove " + LABEL[kind].toLowerCase() + " condition"} onClick={() => put(null)}>Remove</button>
          </div>
        );
      })}
      <Add side={side} nested={nested} known={known} add={(w) => set([...of, w])} />
    </div>
  );
}

function Add({ side, nested, known, add }: { side: string; nested?: boolean; known: Known; add: (w: When) => void }) {
  return (
    <select className="when-add" aria-label={nested ? "Add to this group" : "Add " + side.toLowerCase() + " condition"} value="" onChange={(e) => {
      const k = e.target.value;
      if (k) add(k === "group" ? { any: [fresh("health", known.checks, "")] } : fresh(k as Kind, known.checks, known.versions[0] ?? ""));
    }}>
      <option value="">+ Add condition</option>
      {(Object.keys(LABEL) as Kind[]).map((k) => <option key={k} value={k}>{LABEL[k]}</option>)}
      {!nested && <option value="group">Group (any of, all of)</option>}
    </select>
  );
}

/** One side's conditions. Starts as a single "Add condition"; the group choice appears with the second one. */
export function Conditions({ side, value, change, ...known }: Known & { side: "Source" | "Destination"; value: When | null; change: (w: When | null) => void }) {
  const g = !value ? { all: [] } : isGroup(value) ? value : { all: [value] };
  return <GroupBox g={g} change={change} known={known} side={side} />;
}
