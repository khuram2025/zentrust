import { RecordTable } from "../recordTable";
import { Fragment, useState } from "react";
import { api, can, ChangeRequest, Me, RuleBody, when } from "../api";
import { usePending } from "../pending";
import { useObjects } from "./PolicyObjects";
import { RuleChanges } from "./RuleSets";
import { act, Badge, Err, Page, useLoad, Empty } from "../ui";

const OPS: Record<string, string> = {
  rule_create: "New firewall rule",
  rule_update: "Change firewall rule",
  rule_delete: "Delete firewall rule",
  check_create: "New health check",
  check_update: "Change health check",
  check_delete: "Delete health check",
  object_put: "Save object",
  object_delete: "Delete object",
  rule_set_put: "Publish rule set",
  health_profile_put: "Save health profile",
  health_profile_delete: "Delete health profile",
  network_health_put: "Change a network's health requirement",
  network_default_put: "Change whether members reach each other",
  route: "Route access",
  approval_off: "Turn off two-person approval",
};

const STATE_KIND: Record<ChangeRequest["state"], string> = {
  pending: "pending",
  approved: "approved",
  rejected: "revoked",
  cancelled: "revoked",
  failed: "revoked",
  expired: "revoked",
};

/** What the change proposes, without its bookkeeping fields. */
function proposed(c: ChangeRequest): unknown {
  const { op: _op, id: _id, ...rest } = c.change;
  if ("rule" in rest) return rest.rule;
  if ("check" in rest) return rest.check;
  if ("object" in rest) return rest.object;
  return Object.keys(rest).length ? rest : null;
}

type SetPut = { network: string | null; note: string; restored: number | null; failing_tests: string[]; content: { members_can_reach?: boolean; rules: { id: string; rule: RuleBody }[] } };

/** A published rule set: the rules that differ, rather than every rule twice. */
function SetChange({ c }: { c: ChangeRequest }) {
  const objects = useObjects();
  const to = c.change as unknown as SetPut, from = c.before as { members_can_reach: boolean | null; rules: Record<string, RuleBody> } | null;
  const was = from?.rules ?? {}, is = new Map(to.content.rules.map((r) => [r.id, r.rule]));
  // the stored forms list their fields in different orders
  const same = (a: RuleBody, b: RuleBody) => { const s = (r: RuleBody) => JSON.stringify(Object.entries(r).filter(([, v]) => v != null && v !== false).sort(([x], [y]) => (x < y ? -1 : 1))); return s(a) === s(b); };
  const changes = [
    ...[...is].filter(([id, r]) => !was[id] || !same(was[id], r)).map(([id, r]) => ({ id, name: r.name, kind: was[id] ? "changed" : "added", before: was[id] ?? null, after: r })),
    ...Object.entries(was).filter(([id]) => !is.has(id)).map(([id, r]) => ({ id, name: r.name, kind: "removed", before: r, after: null })),
  ];
  const reach = to.content.members_can_reach;
  return <div className="review">
    <p>{to.network ? "Rules of " + (objects.networks.find((n) => n.id === to.network)?.name ?? to.network) : "Global rules"}{to.restored ? ", back to version " + to.restored : ""}{to.note && <>: {to.note}</>}</p>
    {!!to.failing_tests.length && <p className="note warn">Fails these access tests: {to.failing_tests.join(", ")}</p>}
    {reach != null && from && from.members_can_reach !== reach && <p>Members can reach each other: <del>{from.members_can_reach ? "On" : "Off"}</del> → <ins>{reach ? "On" : "Off"}</ins></p>}
    <RuleChanges changes={changes} objects={objects} />
  </div>;
}

function route(c: ChangeRequest) {
  return c.change.route as { action: string; gateway?: string; prefix?: string; tag?: string } | undefined;
}
function name(c: ChangeRequest): string {
  const r = route(c);
  if (r) {
    const actions: Record<string, string> = { approve: "Approve offer", replace: "Replace approved routes", settings: "Edit route settings", trust: "Trust tag", appliance: "Publish gateway configuration" };
    return [actions[r.action], r.tag, (c.before as { name?: string } | null)?.name ?? r.gateway, r.prefix].filter(Boolean).join(" · ");
  }
  const p = proposed(c) as { name?: string } | null;
  const b = c.before as { name?: string } | null;
  return p?.name ?? b?.name ?? (c.change.name as string | undefined) ?? "";
}

export default function Changes({ me, canDecide }: { me: Me; canDecide: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<ChangeRequest[]>("/changes"));
  const [err, setErr] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const waiting = usePending();
  const run = act(setErr, () => {
    setNote("");
    reload();
    waiting.reload();
  });
  const rows = data ?? [];
  const allowed = (c: ChangeRequest) => c.change.op === "route"
    ? can(me, route(c)?.action === "appliance" ? "admins" : "keys")
    : canDecide;
  return (
    <Page title="Pending changes">
      <p className="muted">
        With two-person approval on (System, Advanced), a second owner or policy admin reviews firewall and health changes.
        A second owner or network admin reviews routes. Publishing appliance routes requires two owners. Nobody approves their own change. A change to something that has changed since it was asked for cannot be
        approved, so what you approve is what you see.
      </p>
      <Err msg={error ?? err} />
      {!!rows.length && <RecordTable id="changes" label="Pending changes">
        <thead><tr><th>Change</th><th>Asked by</th><th>State</th><th /></tr></thead>
        <tbody>
          {rows.map((c) => (
            <Fragment key={c.id}>
              <tr>
                <td>
                  <button className="link" onClick={() => setOpen(open === c.id ? null : c.id)}>{OPS[c.change.op] ?? c.change.op}</button>{" "}
                  <span className="muted">{name(c)}</span>
                </td>
                <td>
                  {c.requested_by}
                  {c.requested_via && <span className="muted small"> (token {c.requested_via})</span>}
                  <div className="muted small">{when(c.created_at)}</div>
                </td>
                <td>
                  <Badge kind={STATE_KIND[c.state]}>{c.state}</Badge>
                  {c.decided_by && <div className="muted small">by {c.decided_by} {c.decided_at ? when(c.decided_at) : ""}</div>}
                  {c.note && <div className="muted small">{c.note}</div>}
                  {c.state === "pending" && <div className="muted small">lapses {when(c.expires_at)}</div>}
                </td>
                <td className="row-actions">
                  {c.state === "pending" && allowed(c) && c.requested_by !== me.username && (
                    <>
                      <button onClick={() => run(() => api.post(`/changes/${c.id}/approve`, { note }))}>Approve</button>
                      <button className="danger" onClick={() => run(() => api.post(`/changes/${c.id}/reject`, { note }))}>Reject</button>
                    </>
                  )}
                  {c.state === "pending" && c.requested_by === me.username && (
                    <button className="ghost" onClick={() => run(() => api.post(`/changes/${c.id}/cancel`))}>Withdraw</button>
                  )}
                </td>
              </tr>
              {open === c.id && (
                <tr>
                  <td colSpan={4}>
                    {c.change.op === "rule_set_put" ? <SetChange c={c} /> : <div className="grid2">
                      <div>
                        <div className="muted small">Now</div>
                        <pre className="small">{c.before ? JSON.stringify(c.before, null, 2) : "(nothing: this is new)"}</pre>
                      </div>
                      <div>
                        <div className="muted small">After the change</div>
                        <pre className="small">{c.change.op.endsWith("_delete") ? "(deleted)" : JSON.stringify(proposed(c), null, 2)}</pre>
                      </div>
                    </div>}
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </RecordTable>}
      {rows.some((c) => c.state === "pending" && allowed(c)) && (
        <label>
          Note with your decision (optional)
          <input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
        </label>
      )}
      {data && rows.length === 0 && <Empty title="Nothing waits for approval">With two-person approval on, each proposed route grant, firewall rule or health check waits here for a second administrator.</Empty>}
    </Page>
  );
}
