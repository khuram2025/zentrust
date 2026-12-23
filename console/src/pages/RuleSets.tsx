import { RecordTable } from "../recordTable";
// A rule set as a whole: what a draft changes, the review before it is published, earlier versions, templates
// that write the usual rules, and hints about rules that do nothing.
import { ReactNode, useState } from "react";
import { api, Hint, minutesText, RuleBody, RuleSet, RuleSetReview, RuleSetVersion, TestResult, when } from "../api";
import { ago } from "../words";
import { Badge, Empty, Err, useLoad } from "../ui";
import { describeWhen, sourceWhen } from "./Conditions";
import { ImpactView } from "./DraftPreview";
import { ObjectField, Objects, Services } from "./PolicyObjects";

/** Where a rule set is in the API: a network's, or the global rules. */
export const setPath = (scope: string) => "/rule-sets/" + (scope || "global");

export function hintText(h: Hint): string {
  switch (h.kind) {
    case "covered": return "Adds nothing: “" + h.name + "” already covers it";
    case "blocked": return "Never applies: “" + h.name + "” blocks all of it";
    case "no_device": return "No device matches its " + h.side + " now";
    case "unused": return "No connection used it in " + h.days + " days";
  }
}

const ACTIONS = { allow: "Allow", deny: "Deny", isolate: "Isolate" };

/** What a rule says, one line per field that is set. */
function lines(r: RuleBody, objects: Objects): [string, string][] {
  const net = (id: string) => objects.networks.find((n) => n.id === id)?.name ?? id;
  const src = sourceWhen(r);
  const all: [string, string | false | null | undefined][] = [
    ["Name", r.name],
    ["State", r.enabled ? "On" : "Off"],
    ["Action", ACTIONS[r.action] ?? r.action],
    ["Source", r.src.map(objects.describe).join(", ")],
    ["Destination", r.dst.map(objects.describe).join(", ")],
    ["Service", r.ports.map(objects.service).join(", ")],
    ["Source conditions", src && describeWhen(src, net)],
    ["Destination conditions", r.dst_when && describeWhen(r.dst_when, net)],
    ["Hours", r.schedule && r.schedule.windows.map((w) => w.days.join(" ") + " " + w.start + "–" + w.end).join("; ") + " (" + r.schedule.tz + ")"],
    ["Starts", r.valid_from != null && when(r.valid_from)],
    ["Ends", r.valid_until != null && when(r.valid_until)],
    ["Recent MFA", r.mfa_max_age_minutes != null && "within " + minutesText(r.mfa_max_age_minutes)],
    ["On request", r.requestable && "up to " + minutesText(r.max_request_minutes)],
    ["While quarantined", r.remediation && "Open"],
    ["Flow log", r.log && "On"],
  ];
  return all.filter((l): l is [string, string] => !!l[1]);
}

const KIND: Record<string, [string, string]> = { added: ["approved", "New"], changed: ["pending", "Changed"], removed: ["revoked", "Removed"] };
export const changeBadge = (kind: string) => <Badge kind={KIND[kind]?.[0] ?? ""}>{KIND[kind]?.[1] ?? kind}</Badge>;

type Change = { id: string; name: string; kind: string; before: RuleBody | null; after: RuleBody | null };

/** Rules that differ: a new or removed rule in full, a changed one by the fields that differ. */
export function RuleChanges({ changes, objects }: { changes: Change[]; objects: Objects }) {
  return (
    <ul className="rule-changes">
      {changes.map((c) => {
        const was = new Map(c.before ? lines(c.before, objects) : []), is = new Map(c.after ? lines(c.after, objects) : []);
        const fields = [...new Set([...was.keys(), ...is.keys()])].filter((k) => c.kind !== "changed" || was.get(k) !== is.get(k))
          .filter((k) => c.kind === "changed" || (k !== "Name" && k !== "State"));
        return (
          <li key={c.id}>
            <div>{changeBadge(c.kind)} <strong>{c.name}</strong></div>
            <dl>{fields.map((k) => (
              <div key={k}><dt>{k}</dt><dd>
                {c.kind === "changed"
                  ? <><del>{was.get(k) ?? "None"}</del> <span aria-hidden="true">→</span> <ins>{is.get(k) ?? "None"}</ins></>
                  : is.get(k) ?? was.get(k)}
              </dd></div>
            ))}</dl>
          </li>
        );
      })}
    </ul>
  );
}

const TEST: Record<TestResult["status"], [string, string]> = { pass: ["approved", "Pass"], fail: ["revoked", "Fail"], empty: ["", "No match"] };
export const testBadge = (s: TestResult["status"]) => <Badge kind={TEST[s][0]}>{TEST[s][1]}</Badge>;

/** Why a test came out as it did. */
export function testText(t: TestResult): string {
  if (t.too_many) return "Names too many device pairs. Use narrower ends.";
  if (t.status === "empty") return "No approved device matches both ends now.";
  const pairs = (n: number) => n + (n === 1 ? " pair" : " pairs");
  if (t.status === "pass") return pairs(t.pairs) + " " + t.expect + (t.held ? ", " + t.held + " held back by the device's own state" : "");
  if (!t.failed) return "Every pair is held back by the device's own state.";
  const x = t.examples[0];
  return t.failed + " of " + pairs(t.pairs) + " " + (t.expect === "allowed" ? "blocked" : "allowed")
    + (x ? ", such as " + x.from + " to " + x.to + (x.rule ? " by “" + x.rule + "”" : "") : "");
}

/**
 * What publishing a draft, or going back to a version, would do; and the button that does it. `base` is the draft
 * or version in the API. If the rules change meanwhile the controller refuses, and the review is made again.
 */
export function Review({ base, restore, objects, done, cancel }: {
  base: string; restore?: number; objects: Objects; done: (answer: unknown) => void; cancel: () => void;
}) {
  const review = useLoad(() => api.get<RuleSetReview>(base + "/review"), [base]);
  const [note, write] = useState("");
  const [anyway, accept] = useState(false);
  const [busy, wait] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const r = review.data;
  if (!r) return review.error ? <Err msg={review.error} /> : <p className="empty">Working out what would change…</p>;
  const failing = r.tests.filter((t) => t.status === "fail");
  const same = !r.changes.length && !r.members_can_reach;
  const blocked = same || !!r.problems.length || (!!failing.length && !anyway);
  async function go() {
    wait(true);
    setErr(null);
    try {
      done(await api.post(base + (restore ? "/restore" : "/publish"), { over: r!.over, note: note.trim(), anyway }));
    } catch (e) {
      setErr((e as Error).message);
      accept(false);
      review.reload();
    } finally {
      wait(false);
    }
  }
  return (
    <div className="review" aria-label="Review">
      <section className="card">
        <h2>Rules</h2>
        {!!r.problems.length && <div className="error" role="alert">
          {r.problems.map((p) => <div key={p.id}><strong>{p.name || "Unnamed rule"}</strong>: {p.message}</div>)}
        </div>}
        {r.members_can_reach && <p>Members can reach each other: <del>{r.members_can_reach.before ? "On" : "Off"}</del> <span aria-hidden="true">→</span> <ins>{r.members_can_reach.after ? "On" : "Off"}</ins></p>}
        {same ? <p className="muted">Nothing differs from the rules that apply now.</p> : <RuleChanges changes={r.changes} objects={objects} />}
      </section>
      {r.impact && !same && <section className="card preview" aria-label="Who it affects">
        <h2>Who it affects</h2>
        <ImpactView impact={r.impact} />
      </section>}
      {!same && !r.problems.length && <section className="card" aria-label="Access tests">
        <div className="line"><h2>Access tests</h2><a href="/policy?tab=test">Manage tests</a></div>
        {r.tests.length ? <ul className="test-list">{r.tests.map((t) => (
          <li key={t.id}>{testBadge(t.status)} <strong>{t.name}</strong> <span className="muted">{testText(t)}{t.status === "fail" && t.fails_now ? ". It fails now too." : ""}</span></li>
        ))}</ul> : <p className="muted">None saved yet. A test, such as “staff reach the file server”, is checked here before every publish.</p>}
      </section>}
      <section className="card">
        <Err msg={err} />
        {!!failing.length && <label className="check">
          <input type="checkbox" checked={anyway} onChange={(e) => accept(e.target.checked)} />
          {restore ? "Go back" : "Publish"} although {failing.length === 1 ? "a test fails" : failing.length + " tests fail"}. The audit log records it.
        </label>}
        <label>Note (optional)<input value={note} maxLength={200} placeholder="Why this changes" onChange={(e) => write(e.target.value)} /></label>
        <div className="row">
          <button type="button" disabled={blocked || busy} onClick={go}>{busy ? "Applying…" : restore ? "Go back to version " + restore : "Publish"}</button>
          <button type="button" className="ghost" disabled={busy} onClick={cancel}>Cancel</button>
        </div>
      </section>
    </div>
  );
}

const SOURCE: Record<RuleSetVersion["source"], string> = { start: "As found", edit: "Rule changed", publish: "Published", restore: "Went back" };

/** Earlier versions, newest first. */
export function History({ set, open }: { set: RuleSet; open?: (n: number) => void }) {
  if (!set.versions.length) return <Empty title="No versions yet">Each change to these rules keeps a version here, so you can go back to how they were.</Empty>;
  return (
    <>
      <p className="muted">The newest {set.versions.length === 1 ? "version" : set.versions.length + " versions"}. Going back shows what would change first. A version keeps the rules as they were; reusable objects keep the members they have now.</p>
      <RecordTable id="versions" label="Rule history">
        <thead><tr><th>Version</th><th>When</th><th>By</th><th>What</th><th className="num">Rules</th>{open && <th />}</tr></thead>
        <tbody>{set.versions.map((v) => (
          <tr key={v.number}>
            <td>{v.number} {v.live && <Badge kind="approved">applies now</Badge>}</td>
            <td data-sort={v.at} title={when(v.at)}>{ago(v.at)}</td>
            <td>{v.by || "—"}</td>
            <td>{SOURCE[v.source] ?? v.source}{v.note && <small>{v.note}</small>}</td>
            <td className="num">{v.rules ?? "—"}</td>
            {open && <td>{!v.live && <button className="link" onClick={() => open(v.number)}>Review and restore</button>}</td>}
          </tr>
        ))}</tbody>
      </RecordTable>
    </>
  );
}

type Template = "isolated" | "servers" | "admin";
const TEMPLATES: Record<Template, [string, string]> = {
  isolated: ["Isolated clients", "Devices that must never reach each other, such as guests or cameras."],
  servers: ["Servers only", "Devices reach the servers on the services you name, and not each other."],
  admin: ["Admin access", "Administrators reach machines over SSH, RDP and HTTPS, after recent MFA."],
};

/** Writes the usual rules from a few choices and adds them to the draft, where they can still be changed. */
export function Templates({ scope, objects, busy, add, cancel }: {
  scope: string; objects: Objects; busy: boolean; add: (rules: RuleBody[], members?: boolean) => void; cancel: () => void;
}) {
  const everyone = scope ? ["network:" + scope] : [];
  const [kind, choose] = useState<Template | null>(null);
  const [src, from] = useState<string[]>([]);
  const [dst, to] = useState<string[]>([]);
  const [ports, open] = useState<string[]>([]);
  const [mfa, fresh] = useState(true);
  const start = (k: Template) => {
    choose(k);
    from(k === "admin" ? [] : everyone);
    to([]);
    open(k === "admin" ? ["tcp:22", "tcp:3389", "tcp:443"] : ["tcp:443"]);
  };
  const rule = (name: string, fields: Partial<RuleBody>): RuleBody => ({
    name, enabled: true, position: 0, src, dst, ports, action: "allow", network: scope || null, log: false,
    schedule: null, valid_from: null, valid_until: null, require_posture: [], remediation: false, requestable: false,
    max_request_minutes: 60, mfa_max_age_minutes: null, ...fields,
  });
  const ready = !!src.length && (kind === "isolated" || (!!dst.length && !!ports.length));
  const submit = () => {
    if (kind === "isolated") add([rule("Isolated clients", { action: "isolate", dst: src, ports: ["any"] })]);
    if (kind === "servers") add([rule("Clients to servers", {})], scope ? false : undefined);
    if (kind === "admin") add([rule("Admin access", { mfa_max_age_minutes: mfa ? 480 : null })]);
  };
  const line = (label: string, field: ReactNode) => <div className="pf-row"><span>{label}</span><div>{field}</div></div>;
  return (
    <div className="templates">
      <div className="template-cards">
        {(Object.keys(TEMPLATES) as Template[]).map((k) => (
          <button key={k} type="button" className="ghost" aria-pressed={kind === k} onClick={() => start(k)}>
            <strong>{TEMPLATES[k][0]}</strong><small>{TEMPLATES[k][1]}</small>
          </button>
        ))}
      </div>
      {kind && (
        <form className="card flush" aria-label={TEMPLATES[kind][0]} onSubmit={(e) => { e.preventDefault(); if (ready && !busy) submit(); }}>
          {line(kind === "isolated" ? "Devices" : kind === "servers" ? "Clients" : "Admins",
            <ObjectField label={kind === "isolated" ? "Devices" : kind === "servers" ? "Clients" : "Admins"} values={src} change={from} objects={objects} />)}
          {kind !== "isolated" && line(kind === "servers" ? "Servers" : "Machines",
            <ObjectField label={kind === "servers" ? "Servers" : "Machines"} values={dst} change={to} objects={objects} />)}
          {kind !== "isolated" && line("Services", <Services values={ports} change={open} objects={objects} />)}
          {kind === "admin" && line("MFA", <label className="check"><input type="checkbox" checked={mfa} onChange={(e) => fresh(e.target.checked)} />Ask for MFA within the last 8 hours</label>)}
          <div className="pf-row"><span>Result</span><p className="muted">
            {kind === "isolated" ? "One isolation rule. These devices cannot connect to each other on any service, even where another rule allows it. What they reach elsewhere stays."
              : kind === "servers" ? "One allow rule." + (scope ? " Members can reach each other is turned off, so everything else between members closes unless another rule allows it." : " Where a network lets its members reach each other, that stays; use the network's own rules to change it.")
              : "One allow rule" + (mfa ? " that opens for a user's devices while their last MFA is under 8 hours old." : ".")}
          </p></div>
          <div className="pf-row"><span /><div className="row">
            <button disabled={!ready || busy}>Add to draft</button>
            <button type="button" className="ghost" disabled={busy} onClick={cancel}>Cancel</button>
          </div></div>
        </form>
      )}
      {!kind && <button type="button" className="ghost" onClick={cancel}>Cancel</button>}
    </div>
  );
}
