// What a healthy, at-risk or unhealthy member of a network can reach, rule by rule, and one place to change it:
// edits and new rows are drafts, worked out by the controller, until they are saved together.
import { useEffect, useState } from "react";
import { api, HealthStatus, HealthTiers, Rule, RuleBody } from "../api";
import { Badge, Err, isPending, PendingNote, Table, useLoad } from "../ui";
import { useLive } from "../live";
import { CONSEQUENCE, HEALTH } from "../words";
import { Least, leastOf, ruleBody, withLeast } from "./Conditions";
import { DraftPreview } from "./DraftPreview";
import { Chips, ObjectField, Objects, Services, useObjects } from "./PolicyObjects";

type Draft = { id?: string; rule: RuleBody };
const SHOWN: HealthStatus[] = ["healthy", "at_risk", "unhealthy"];
const CELL = { yes: ["approved", "Allowed"], depends: ["pending", "With conditions"], no: ["revoked", "Blocked"] } as const;
const LEAST: [Least | "", string][] = [["healthy", "Healthy only"], ["at_risk", "Healthy or at risk"], ["", "Any health"]];
const WHO: Record<Least | "", string> = { healthy: "Healthy devices", at_risk: "Healthy or at-risk devices", "": "Members" };

const blank = (network: string): RuleBody => ({
  name: "", enabled: true, position: 0, src: ["network:" + network], dst: [], ports: [], action: "allow", network, log: false,
  min_health: null, src_when: null, dst_when: null, schedule: null, valid_from: null, valid_until: null,
  require_posture: [], remediation: false, requestable: false, max_request_minutes: 60, mfa_max_age_minutes: null,
});

function NewRow({ network, objects, add, cancel }: { network: string; objects: Objects; add: (r: RuleBody) => void; cancel: () => void }) {
  const [dst, setDst] = useState<string[]>([]);
  const [ports, setPorts] = useState<string[]>([]);
  const [least, setLeast] = useState<Least | "">("healthy");
  const [name, setName] = useState("");
  const suggested = (WHO[least] + " to " + (dst.map(objects.describe).join(", ") || "…")).slice(0, 64);
  const ready = dst.length > 0 && ports.length > 0;
  return (
    <form className="card tier-new" aria-label="Add access by health" onSubmit={(e) => {
      e.preventDefault();
      if (ready) add(withLeast({ ...blank(network), name: name.trim() || suggested, dst, ports }, least));
    }}>
      <h3>Add access</h3>
      <label>Who may connect<select value={least} onChange={(e) => setLeast(e.target.value as Least | "")}>
        {LEAST.map(([k, v]) => <option key={k} value={k}>{v}</option>)}
      </select></label>
      <div><span>To</span><ObjectField label="Destination" values={dst} change={setDst} objects={objects} /></div>
      <div><span>Service</span><Services values={ports} change={setPorts} objects={objects} /></div>
      <label>Rule name<input maxLength={64} value={name} placeholder={suggested} onChange={(e) => setName(e.target.value)} /></label>
      <div className="row">
        <button disabled={!ready}>Add to the view</button>
        <button type="button" className="ghost" onClick={cancel}>Cancel</button>
        {!ready && <small className="muted">Choose a destination and a service.</small>}
      </div>
    </form>
  );
}

export function NetworkTiers({ id, canEdit, judged }: { id: string; canEdit: boolean; judged: boolean }) {
  const saved = useLoad(() => api.get<HealthTiers>("/networks/" + id + "/health/tiers"), [id]);
  const objects = useObjects();
  const [drafts, setDrafts] = useState<Draft[]>([]);
  const [drafted, setDrafted] = useState<HealthTiers | null>(null);
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [notice, say] = useState("");
  useLive(["health_changed", "policy_changed", "network_changed"], saved.reload);
  const key = JSON.stringify(drafts);
  useEffect(() => {
    if (key === "[]") { setDrafted(null); return; }
    let stale = false;
    api.post<HealthTiers>("/networks/" + id + "/health/tiers", { rules: JSON.parse(key) })
      .then((v) => { if (!stale) { setDrafted(v); setErr(null); } })
      .catch((e: Error) => { if (!stale) setErr(e.message); });
    return () => { stale = true; };
  }, [id, key, saved.data]);
  const v = (drafts.length && drafted) || saved.data;
  const net = (n: string) => objects.networks.find((x) => x.id === n)?.name ?? n;
  const state = (s: HealthStatus) => v?.states.find((x) => x.status === s);
  const unknown = state("unknown");
  const open = v?.rules.some((r) => r.rule.builtin);
  // a change that puts a rule back as it is saved is no longer a change
  const setLeast = (rule: Rule, least: Least | "", index: number | null) => {
    say("");
    const draft = index != null ? drafts[index] : undefined;
    if (draft && !draft.id) return setDrafts(drafts.map((d, i) => (i === index ? { rule: withLeast(d.rule, least) } : d)));
    const stored = saved.data?.rules.find((r) => r.rule.id === rule.id)?.rule;
    if (!stored) return;
    const others = drafts.filter((d) => d.id !== rule.id);
    setDrafts(leastOf(stored, id) === least ? others : [...others, { id: rule.id, rule: withLeast(ruleBody(stored), least) }]);
  };
  async function save() {
    setBusy(true);
    setErr(null);
    say("");
    let left = drafts, waits = false;
    try {
      for (const d of drafts) {
        const r = await (d.id ? api.put("/rules/" + d.id, d.rule) : api.post("/networks/" + id + "/firewall/rules", d.rule));
        waits = waits || isPending(r);
        left = left.filter((x) => x !== d);
      }
      if (!waits) say("Access by health saved.");
    } catch (e) {
      setErr((left.length < drafts.length ? drafts.length - left.length + " of " + drafts.length + " changes were saved. " : "") + (e as Error).message);
    } finally {
      setPending(waits);
      setDrafts(left);
      setBusy(false);
      saved.reload();
    }
  }
  return (
    <section aria-label="Access by health">
      <div className="line"><h2 className="sub-title">Access by health</h2>
        {canEdit && !adding && <button type="button" className="ghost" onClick={() => setAdding(true)}>Add access</button>}</div>
      <p className="muted small">What a member can open connections to, by its health in this network.{" "}
        {!judged && "No profile is required yet, so no member has a health state, and access that asks for one lets nobody in."}</p>
      <Err msg={saved.error || err} />
      <PendingNote show={pending} />
      {notice && <div role="status" className="ok">{notice}</div>}
      {open && <p className="note warn">“Members can reach each other” is on, so members reach each other whatever the rows below say.{" "}
        <a href={"/networks?id=" + id + "&tab=firewall"}>Change it under Firewall</a></p>}
      {v && <Table className="tiers">
        <thead><tr><th>Access</th><th>To</th><th>Service</th><th>Who may connect</th>
          {SHOWN.map((s) => {
            const x = state(s);
            return <th key={s}><span title={x?.devices.map((d) => d.name).join(", ")}>{HEALTH[s][1]} ({x?.devices.length ?? 0})</span>
              {x && x.consequence !== "warn" && <small>{CONSEQUENCE[x.consequence]}</small>}</th>;
          })}</tr></thead>
        <tbody>
          {v.rules.map(({ rule, access, draft }) => {
            const own = rule.network === id && !rule.builtin;
            const least = rule.builtin ? "" : leastOf(rule, id);
            const isNew = draft != null && !drafts[draft]?.id;
            const edit = (own ? "/networks?id=" + id + "&tab=firewall&edit=" : "/policy?edit=") + rule.id;
            return (
              <tr key={draft != null && isNew ? "new" + draft : rule.id} className={draft != null ? "changed" : undefined}>
                <td>{rule.builtin || isNew ? <strong>{rule.name}</strong> : <a href={edit}><strong>{rule.name}</strong></a>}
                  {draft != null && <Badge kind="sel">{isNew ? "New" : "Changed"}</Badge>}
                  {rule.status !== "active" && !isNew && <Badge kind="pending">{rule.status.replace(/_/g, " ")}</Badge>}
                  <small>{rule.builtin ? "Default of this network" : own ? "" : "Global rule"}</small></td>
                <td><Chips values={rule.dst} objects={objects} /></td>
                <td>{rule.ports.map((p) => <div key={p} title={p}>{objects.service(p)}</div>)}</td>
                <td>{own && canEdit && least !== null
                  ? <select aria-label={"Who may use " + rule.name} value={least} disabled={busy} onChange={(e) => setLeast(rule, e.target.value as Least | "", draft)}>
                    {LEAST.map(([k, t]) => <option key={k} value={k}>{t}</option>)}
                  </select>
                  : least === null ? "Set by its conditions" : LEAST.find(([k]) => k === least)?.[1]}
                  {isNew && <button type="button" className="link" disabled={busy} onClick={() => setDrafts(drafts.filter((_, i) => i !== draft))}>Remove</button>}</td>
                {SHOWN.map((s) => <td key={s}><Badge kind={CELL[access[s]][0]}>{CELL[access[s]][1]}</Badge></td>)}
              </tr>
            );
          })}
          {!v.rules.length && <tr><td colSpan={7} className="muted">No rule lets members open connections yet.</td></tr>}
        </tbody>
      </Table>}
      {v && <p className="caveat">
        {!!unknown?.devices.length && <>{unknown.devices.length} {unknown.devices.length === 1 ? "member has" : "members have"} not reported every check; access that asks for a health state leaves {unknown.devices.length === 1 ? "it" : "them"} out. </>}
        {!!v.restrictions && <>{v.restrictions} deny or isolation {v.restrictions === 1 ? "rule applies" : "rules apply"} on top, whatever the health. </>}
        “With conditions” means something besides health also decides, such as MFA, the client version or the destination.
      </p>}
      {adding && <NewRow network={id} objects={objects} cancel={() => setAdding(false)} add={(rule) => { say(""); setDrafts([...drafts, { rule }]); setAdding(false); }} />}
      {!!drafts.length && <div className="card tier-save">
        <DraftPreview live net={net} scenario={{ kind: "rules", rules: drafts }} disabled={busy} />
        <div className="row">
          <button disabled={busy || !!err} onClick={save}>{busy ? "Saving…" : "Save " + drafts.length + (drafts.length === 1 ? " change" : " changes")}</button>
          <button type="button" className="ghost" disabled={busy} onClick={() => { setErr(null); setDrafts([]); }}>Undo changes</button>
        </div>
      </div>}
    </section>
  );
}
